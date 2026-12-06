package output

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"os"
	"time"

	"github.com/latis-sh/latis/internal/model"
)

// CycloneDX 1.7 CBOM structures (ECMA-424).
type cbomDoc struct {
	Schema       string          `json:"$schema"`
	BOMFormat    string          `json:"bomFormat"`
	SpecVersion  string          `json:"specVersion"`
	SerialNumber string          `json:"serialNumber"`
	Version      int             `json:"version"`
	Metadata     cbomMetadata    `json:"metadata"`
	Components   []cbomComponent `json:"components"`
}

type cbomMetadata struct {
	Timestamp string     `json:"timestamp"`
	Tools     cbomTools  `json:"tools"`
	Component cbomTarget `json:"component"`
}

type cbomTools struct {
	Components []cbomToolComp `json:"components"`
}

type cbomToolComp struct {
	Type    string `json:"type"`
	Name    string `json:"name"`
	Version string `json:"version"`
}

type cbomTarget struct {
	Type    string `json:"type"`
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
}

type cbomComponent struct {
	Type             string           `json:"type"`
	BOMRef           string           `json:"bom-ref"`
	Name             string           `json:"name"`
	CryptoProperties cryptoProperties `json:"cryptoProperties"`
	Properties       []cbomProperty   `json:"properties,omitempty"`
}

type cryptoProperties struct {
	AssetType             string                 `json:"assetType"`
	AlgorithmProperties   *algorithmProperties   `json:"algorithmProperties,omitempty"`
	CertificateProperties *certificateProperties `json:"certificateProperties,omitempty"`
	ProtocolProperties    *protocolProperties    `json:"protocolProperties,omitempty"`
	OID                   string                 `json:"oid,omitempty"`
}

type algorithmProperties struct {
	Primitive                string `json:"primitive,omitempty"`
	NISTQuantumSecurityLevel int    `json:"nistQuantumSecurityLevel"`
}

type certificateProperties struct {
	SubjectName           string `json:"subjectName,omitempty"`
	IssuerName            string `json:"issuerName,omitempty"`
	NotValidBefore        string `json:"notValidBefore,omitempty"`
	NotValidAfter         string `json:"notValidAfter,omitempty"`
	SignatureAlgorithmRef string `json:"signatureAlgorithmRef,omitempty"`
	SubjectPublicKeyRef   string `json:"subjectPublicKeyRef,omitempty"`
}

type protocolProperties struct {
	Type    string `json:"type,omitempty"`
	Version string `json:"version,omitempty"`
}

type cbomProperty struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// RenderCBOM encodes a ScanResult into CycloneDX 1.7 CBOM JSON with estate-ready bom-refs.
func RenderCBOM(res *model.ScanResult, toolVersion string) ([]byte, error) {
	seen := map[string]bool{}
	comps := make([]cbomComponent, 0, len(res.Assets))

	for _, a := range res.Assets {
		if seen[a.BomRef] {
			continue
		}
		seen[a.BomRef] = true

		cp := cryptoProperties{
			AssetType: a.AssetType,
			OID:       a.OID,
		}
		switch a.AssetType {
		case "algorithm":
			cp.AlgorithmProperties = &algorithmProperties{
				Primitive:                a.Primitive,
				NISTQuantumSecurityLevel: a.NISTQuantumLevel,
			}
		case "certificate":
			cp.CertificateProperties = &certificateProperties{
				SubjectName:           a.CertSubject,
				IssuerName:            a.CertIssuer,
				NotValidBefore:        a.CertNotBefore,
				NotValidAfter:         a.CertNotAfter,
				SignatureAlgorithmRef: a.CertSigAlgRef,
				SubjectPublicKeyRef:   a.CertPubKeyRef,
			}
		case "protocol":
			cp.ProtocolProperties = &protocolProperties{
				Type:    a.ProtocolType,
				Version: a.ProtocolVersion,
			}
		}

		props := []cbomProperty{
			{Name: "latis:posture", Value: string(a.Posture)},
			{Name: "latis:file", Value: a.File},
			{Name: "latis:policy", Value: res.Policy},
		}
		if a.Line > 0 {
			props = append(props, cbomProperty{Name: "latis:line", Value: fmt.Sprintf("%d", a.Line)})
		}

		comps = append(comps, cbomComponent{
			Type:             "cryptographic-asset",
			BOMRef:           a.BomRef,
			Name:             a.Name,
			CryptoProperties: cp,
			Properties:       props,
		})
	}

	doc := cbomDoc{
		Schema:       "http://cyclonedx.org/schema/bom-1.7.schema.json",
		BOMFormat:    "CycloneDX",
		SpecVersion:  "1.7",
		SerialNumber: "urn:uuid:" + randomUUIDv4(),
		Version:      1,
		Metadata: cbomMetadata{
			Timestamp: time.Now().UTC().Format(time.RFC3339),
			Tools: cbomTools{
				Components: []cbomToolComp{{
					Type:    "application",
					Name:    "latis",
					Version: toolVersion,
				}},
			},
			Component: cbomTarget{
				Type:    "application",
				Name:    res.Repo,
				Version: res.CommitSHA,
			},
		},
		Components: comps,
	}

	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// WriteFile writes bytes cleanly to path.
func WriteFile(path string, data []byte) error {
	return os.WriteFile(path, data, 0o644)
}

func randomUUIDv4() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}
