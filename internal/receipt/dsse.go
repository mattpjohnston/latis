package receipt

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync/atomic"
	"unicode/utf8"
)

const (
	statementType = "https://in-toto.io/Statement/v1"
	predicateType = "https://latis.dev/receipt/v1"
	payloadType   = "application/vnd.in-toto+json"
	bundleType    = "application/vnd.dev.sigstore.bundle.v0.3+json"
)

type subject struct {
	Name   string            `json:"name"`
	Digest map[string]string `json:"digest"`
}

type statement struct {
	Type          string    `json:"_type"`
	Subject       []subject `json:"subject"`
	PredicateType string    `json:"predicateType"`
	Predicate     *Receipt  `json:"predicate"`
}

type dsseSignature struct {
	KeyID string `json:"keyid,omitempty"`
	Sig   string `json:"sig"`
}

type envelope struct {
	PayloadType string          `json:"payloadType"`
	Payload     string          `json:"payload"`
	Signatures  []dsseSignature `json:"signatures"`
}

// The verifier supplies its own public key. Both Sigstore's key hint and
// the DSSE keyid are empty so they agree without directing key discovery.
type bundle struct {
	MediaType            string `json:"mediaType"`
	VerificationMaterial struct {
		PublicKey *struct{} `json:"publicKey"`
	} `json:"verificationMaterial"`
	Envelope envelope `json:"dsseEnvelope"`
}

func pae(payload []byte) []byte {
	header := "DSSEv1 " + strconv.Itoa(len(payloadType)) + " " + payloadType + " " + strconv.Itoa(len(payload)) + " "
	return append([]byte(header), payload...)
}

// ExportAttestation signs an intact receipt as an in-toto Statement v1.
func ExportAttestation(r *Receipt, priv ed25519.PrivateKey, format string) (json.RawMessage, error) {
	if format != "dsse" && format != "sigstore-bundle" {
		return nil, errors.New("--format must be dsse or sigstore-bundle")
	}
	if err := checkSigningInput(r, priv); err != nil {
		return nil, err
	}
	payload, err := json.Marshal(statement{
		Type: statementType,
		Subject: []subject{
			{"git-commit", map[string]string{"gitCommit": r.HeadCommitSHA}},
			{"latis-receipt", map[string]string{"sha256": strings.TrimPrefix(r.ReceiptID, "sha256:")}},
		},
		PredicateType: predicateType,
		Predicate:     r,
	})
	if err != nil {
		return nil, err
	}
	env := envelope{
		PayloadType: payloadType,
		Payload:     base64.StdEncoding.EncodeToString(payload),
		Signatures:  []dsseSignature{{Sig: base64.StdEncoding.EncodeToString(ed25519.Sign(priv, pae(payload)))}},
	}
	var output any = env
	if format == "sigstore-bundle" {
		b := bundle{MediaType: bundleType, Envelope: env}
		b.VerificationMaterial.PublicKey = &struct{}{}
		output = b
	}
	data, err := json.MarshalIndent(output, "", "  ")
	if err != nil {
		return nil, err
	}
	if len(data)+1 > MaxReceiptBytes {
		return nil, fmt.Errorf("attestation exceeds maximum size of %d bytes", MaxReceiptBytes)
	}
	return data, nil
}

// The receipt ID excludes its native signature. Retain both to detect
// replacement of either part of the predicate after parsing.
type attestation struct {
	receiptID string
	native    SignatureEntry
	message   []byte
	sig       []byte
	keyID     atomic.Pointer[string]
}

func decodeDSSE(s string) ([]byte, error) {
	if strings.ContainsAny(s, "\r\n") {
		return nil, errors.New("unexpected newline in base64")
	}
	encoding := base64.StdEncoding
	if strings.ContainsAny(s, "-_") {
		encoding = base64.URLEncoding
	}
	if !strings.HasSuffix(s, "=") {
		encoding = encoding.WithPadding(base64.NoPadding)
	}
	return encoding.Strict().DecodeString(s)
}

func parseAttestation(data []byte, bundled bool) (*Receipt, error) {
	var env envelope
	if bundled {
		var b bundle
		if err := DecodeStrictJSON(data, &b); err != nil {
			return nil, err
		}
		if b.MediaType != bundleType || b.VerificationMaterial.PublicKey == nil {
			return nil, errors.New("expected a Sigstore v0.3 bundle with publicKey verification material")
		}
		env = b.Envelope
	} else if err := DecodeStrictJSON(data, &env); err != nil {
		return nil, err
	}
	if env.PayloadType != payloadType || len(env.Signatures) != 1 || env.Signatures[0].KeyID != "" {
		return nil, errors.New("expected an in-toto DSSE envelope with one signature and no keyid")
	}
	sig, err := decodeDSSE(env.Signatures[0].Sig)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, errors.New("invalid DSSE Ed25519 signature")
	}
	payload, err := decodeDSSE(env.Payload)
	if err != nil {
		return nil, fmt.Errorf("decode DSSE payload: %w", err)
	}
	if !utf8.Valid(payload) {
		return nil, errors.New("DSSE payload is not valid UTF-8")
	}
	var s statement
	if err := DecodeStrictJSON(payload, &s); err != nil {
		return nil, fmt.Errorf("decode in-toto statement: %w", err)
	}
	if s.Type != statementType || s.PredicateType != predicateType {
		return nil, errors.New("expected an in-toto Statement v1 with a Latis receipt predicate")
	}
	r := s.Predicate
	if err := r.ValidateInvariants(); err != nil {
		return nil, err
	}
	if len(s.Subject) < 1 || len(s.Subject) > 2 || s.Subject[0].Name != "git-commit" ||
		len(s.Subject[0].Digest) != 1 || s.Subject[0].Digest["gitCommit"] != r.HeadCommitSHA {
		return nil, errors.New("in-toto subject must match head_commit_sha")
	}
	if len(s.Subject) == 2 {
		digest, ok := s.Subject[1].Digest["sha256"]
		if s.Subject[1].Name != "latis-receipt" || len(s.Subject[1].Digest) != 1 ||
			!ok || len(digest) != 64 || !isValidGitHexSHA(digest) || "sha256:"+digest != r.ReceiptID {
			return nil, errors.New("in-toto receipt subject must match receipt_id")
		}
	}
	r.dsse = &attestation{receiptID: r.ReceiptID, native: r.nativeSignature(), message: pae(payload), sig: sig}
	return r, nil
}

func (r *Receipt) nativeSignature() SignatureEntry {
	if r.Signature == nil {
		return SignatureEntry{}
	}
	return *r.Signature
}

func (r *Receipt) producerSignature() *SignatureEntry {
	if r.dsse == nil {
		return r.Signature
	}
	sig := &SignatureEntry{Algorithm: "dsse-ed25519", Value: base64.StdEncoding.EncodeToString(r.dsse.sig)}
	if id := r.dsse.keyID.Load(); id != nil {
		sig.KeyID = *id
	}
	return sig
}

func (a *attestation) verify(trusted map[string]ed25519.PublicKey) (TrustedProducerStatus, []string) {
	for keyID, pub := range trusted {
		if len(pub) == ed25519.PublicKeySize && SHA256Digest(pub) == keyID && ed25519.Verify(pub, a.message, a.sig) {
			// Record the matched key for evidence mapping. Never use it as trust input.
			a.keyID.Store(&keyID)
			return ProducerVerified, nil
		}
	}
	return ProducerNotEstablished, []string{"DSSE signature did not match any trusted Ed25519 public key"}
}
