package receipt_test

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/receipt"
)

type testEnvelope struct {
	PayloadType string `json:"payloadType"`
	Payload     []byte `json:"payload"`
	Signatures  []struct {
		Sig []byte `json:"sig"`
	} `json:"signatures"`
}

func (e testEnvelope) message() []byte {
	return fmt.Appendf(nil, "DSSEv1 %d %s %d %s", len(e.PayloadType), e.PayloadType, len(e.Payload), e.Payload)
}

func attestationKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func TestReceiptAttestationInterop(t *testing.T) {
	t.Parallel()
	r := makeValidSealedReceipt(t)
	r.Repo = "équipe/解析???~~~"
	if err := receipt.NormalizeAndSeal(r); err != nil {
		t.Fatal(err)
	}
	pub, priv := attestationKey(t)
	export := func(format string) []byte {
		t.Helper()
		raw, err := receipt.ExportAttestation(r, priv, format)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	raw := export("dsse")
	bundled := export("sigstore-bundle")
	if !bytes.Equal(raw, export("dsse")) || !bytes.Equal(bundled, export("sigstore-bundle")) {
		t.Fatal("export changed for the same receipt and key")
	}
	var bundle struct {
		MediaType string `json:"mediaType"`
		Material  struct {
			PublicKey map[string]string `json:"publicKey"`
		} `json:"verificationMaterial"`
		Envelope json.RawMessage `json:"dsseEnvelope"`
	}
	if err := json.Unmarshal(bundled, &bundle); err != nil || bundle.MediaType != "application/vnd.dev.sigstore.bundle.v0.3+json" ||
		bundle.Material.PublicKey == nil || len(bundle.Material.PublicKey) != 0 {
		t.Fatalf("unexpected bundle material or version: %v, %+v", err, bundle.Material)
	}
	var nested bytes.Buffer
	if err := json.Indent(&nested, bundle.Envelope, "", "  "); err != nil || !bytes.Equal(raw, nested.Bytes()) {
		t.Fatal("bundle did not contain the same DSSE envelope")
	}
	var env testEnvelope
	if err := json.Unmarshal(raw, &env); err != nil || env.PayloadType != "application/vnd.in-toto+json" ||
		len(env.Signatures) != 1 || !ed25519.Verify(pub, env.message(), env.Signatures[0].Sig) {
		t.Fatalf("invalid DSSE signature over in-toto PAE: %v", err)
	}
	if bytes.Contains(bundled, []byte(`"keyid"`)) {
		t.Fatal("DSSE must omit keyid, including for Sigstore bundles")
	}
	for _, name := range []string{"slsa", "model_changes", "check_bounds", "trace_coverage", "semantic_relation"} {
		if strings.Contains(strings.ToLower(string(env.Payload)), name) {
			t.Errorf("unexpected %q in export", name)
		}
	}
	var s struct {
		Type    string `json:"_type"`
		Subject []struct {
			Name   string
			Digest map[string]string
		}
		PredicateType string
		Predicate     json.RawMessage
	}
	if err := json.Unmarshal(env.Payload, &s); err != nil || s.Type != "https://in-toto.io/Statement/v1" ||
		s.PredicateType != "https://latis.dev/receipt/v1" || len(s.Subject) != 2 || s.Subject[0].Name != "git-commit" ||
		s.Subject[0].Digest["gitCommit"] != r.HeadCommitSHA || "sha256:"+s.Subject[1].Digest["sha256"] != r.ReceiptID {
		t.Fatalf("incorrect subject or statement type: %v, %s", err, env.Payload)
	}
	if want, err := json.Marshal(r); err != nil || !bytes.Equal(want, s.Predicate) {
		t.Fatalf("statement dropped or changed receipt evidence: %s", s.Predicate)
	}
	// The runs of '?' and '~' in the repo name exercise both URL alphabet substitutions.
	urlEncoded := bytes.Replace(raw, []byte(base64.StdEncoding.EncodeToString(env.Payload)),
		[]byte(base64.RawURLEncoding.EncodeToString(env.Payload)), 1)
	sig := env.Signatures[0].Sig
	urlEncoded = bytes.Replace(urlEncoded, []byte(base64.StdEncoding.EncodeToString(sig)),
		[]byte(base64.RawURLEncoding.EncodeToString(sig)), 1)
	other, _ := attestationKey(t)
	for _, data := range [][]byte{raw, bundled, urlEncoded} {
		got, err := receipt.ParseReceipt(data)
		if err != nil {
			t.Fatal(err)
		}
		keys := map[string]ed25519.PublicKey{receipt.SHA256Digest(other): other}
		if status, _ := receipt.VerifySignature(got, keys); status == receipt.ProducerVerified {
			t.Fatal("accepted wrong public key")
		}
		keys[receipt.SHA256Digest(pub)] = pub
		if status, reasons := receipt.VerifySignature(got, keys); status != receipt.ProducerVerified {
			t.Fatalf("did not find trusted signer: %v", reasons)
		}
		if err := receipt.SignReceipt(got, priv); err == nil {
			t.Fatal("signed an attestation as a native receipt")
		}
		if _, err := receipt.ExportAttestation(got, priv, "dsse"); err == nil {
			t.Fatal("exported a nested attestation")
		}
		got.Repo = "elsewhere"
		if err := receipt.NormalizeAndSeal(got); err != nil {
			t.Fatal(err)
		}
		if status, _ := receipt.VerifySignature(got, keys); status == receipt.ProducerVerified {
			t.Fatal("re-sealing a modified receipt retained producer trust")
		}
	}
}

func TestReceiptAttestationRejectsInvalidUTF8Evidence(t *testing.T) {
	t.Parallel()
	r := makeValidSealedReceipt(t)
	// The JSON decoder replaces an invalid byte with U+FFFD, preserving this digest.
	r.ModelChanges = json.RawMessage(`"\ufffd"`)
	if err := receipt.NormalizeAndSeal(r); err != nil {
		t.Fatal(err)
	}
	r.ModelChanges = json.RawMessage("\"\xff\"")
	_, priv := attestationKey(t)
	if _, err := receipt.ExportAttestation(r, priv, "dsse"); err == nil {
		t.Fatal("exported a DSSE payload with invalid UTF-8")
	}
}

func TestReceiptAttestationRejectsMalformedInput(t *testing.T) {
	t.Parallel()
	r := makeValidSealedReceipt(t)
	pub, priv := attestationKey(t)
	keys := map[string]ed25519.PublicKey{receipt.SHA256Digest(pub): pub}
	raw, err := receipt.ExportAttestation(r, priv, "sigstore-bundle")
	if err != nil {
		t.Fatal(err)
	}
	var b struct {
		Envelope testEnvelope `json:"dsseEnvelope"`
	}
	if err = json.Unmarshal(raw, &b); err != nil {
		t.Fatal(err)
	}
	env := b.Envelope
	predicate, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	modify := func(data []byte, before, after string) []byte {
		t.Helper()
		if !bytes.Contains(data, []byte(before)) {
			t.Fatalf("missing fixture value %q", before)
		}
		return bytes.Replace(data, []byte(before), []byte(after), 1)
	}
	// Re-sign malformed statements so a signature mismatch cannot mask a
	// missing type, subject, or embedded receipt check.
	wrap := func(payload []byte, resign bool) []byte {
		t.Helper()
		out := modify(raw, base64.StdEncoding.EncodeToString(env.Payload), base64.StdEncoding.EncodeToString(payload))
		if resign {
			changed := env
			changed.Payload = payload
			sig := ed25519.Sign(priv, changed.message())
			out = modify(out, base64.StdEncoding.EncodeToString(env.Signatures[0].Sig), base64.StdEncoding.EncodeToString(sig))
		}
		return out
	}
	digest := `{"sha256":"` + strings.TrimPrefix(r.ReceiptID, "sha256:") + `"}`
	short, nonHex := strings.Repeat("a", 40), strings.Repeat("g", 64)
	for _, tc := range []struct{ name, id, digest string }{
		{"missing sha256", "sha256:", `{"md5":"abc"}`},
		{"empty sha256", "sha256:", `{"sha256":""}`},
		{"short sha256", "sha256:" + short, `{"sha256":"` + short + `"}`},
		{"non-hex sha256", "sha256:" + nonHex, `{"sha256":"` + nonHex + `"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			payload := modify(env.Payload, r.ReceiptID, tc.id)
			payload = modify(payload, digest, tc.digest)
			if _, parseErr := receipt.ParseReceipt(wrap(payload, true)); parseErr == nil {
				t.Fatal("parsed malformed receipt subject")
			}
		})
	}
	envelope, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	sig := base64.StdEncoding.EncodeToString(env.Signatures[0].Sig)
	// The last sextet before "==" is A, Q, g or w. Set its lowest unused bit.
	last := len(sig) - 3
	padBits := sig[:last] + string(sig[last]+1) + "=="
	for name, data := range map[string][]byte{
		"carriage return":          modify(raw, sig, sig[:4]+`\r`+sig[4:]),
		"line feed":                modify(raw, sig, sig[:4]+`\n`+sig[4:]),
		"mixed alphabets":          modify(raw, sig, "+_"+sig[2:]),
		"bad padding":              modify(raw, sig, strings.TrimSuffix(sig, "=")),
		"nonzero pad bits":         modify(raw, sig, padBits),
		"trailing envelope token":  append(envelope, ` {}`...),
		"trailing bundle token":    append(bytes.Clone(raw), ` null`...),
		"trailing statement token": wrap(append(bytes.Clone(env.Payload), ` true`...), true),
		"invalid UTF-8 payload":    wrap(modify(env.Payload, r.Repo, "\xff"), true),
	} {
		t.Run(name, func(t *testing.T) {
			if _, parseErr := receipt.ParseReceipt(data); parseErr == nil || !strings.HasPrefix(parseErr.Error(), "parse receipt: ") {
				t.Fatalf("expected receipt parse error, got %v", parseErr)
			}
		})
	}
	for name, data := range map[string][]byte{
		"wrong bundle version":      modify(raw, "v0.3+json", "v0.2+json"),
		"missing key material":      modify(raw, `"publicKey": {}`, `"publicKey": null`),
		"unknown key":               modify(raw, `"sig":`, `"keyid":"other","sig":`),
		"unexpected algorithm":      modify(raw, `"sig":`, `"algorithm":"rsa","sig":`),
		"wrong payload type":        modify(raw, env.PayloadType, "application/json"),
		"missing signature":         modify(raw, sig, ""),
		"second signature":          modify(raw, `"signatures": [`, `"signatures": [{},`),
		"duplicate envelope key":    modify(raw, `"payload":`, `"payload":"AA==","payload":`),
		"duplicate signature field": modify(raw, `"sig":`, `"Sig":"","sig":`),
		"duplicate verdict":         wrap(modify(env.Payload, `"verdict":`, `"verdict":"failed","verdict":`), true),
		"wrong predicate":           wrap(modify(env.Payload, "https://latis.dev/receipt/v1", "https://example.org/v1"), true),
		"wrong statement":           wrap(modify(env.Payload, "Statement/v1", "Statement/v2"), true),
		"wrong commit":              wrap(modify(env.Payload, r.HeadCommitSHA, r.BaseSHA), true),
		"wrong receipt digest":      wrap(modify(env.Payload, strings.TrimPrefix(r.ReceiptID, "sha256:"), strings.Repeat("0", 64)), true),
		"changed verdict":           wrap(modify(env.Payload, `"verdict":"passed"`, `"verdict":"failed"`), true),
		"changed bytes":             wrap(append(bytes.Clone(env.Payload), ' '), false),
		"missing predicate":         wrap(modify(env.Payload, string(predicate), "null"), true),
		"oversize":                  append(bytes.Clone(raw), bytes.Repeat([]byte(" "), receipt.MaxReceiptBytes-len(raw)+1)...),
	} {
		t.Run(name, func(t *testing.T) {
			got, parseErr := receipt.ParseReceipt(data)
			if parseErr != nil {
				return
			}
			if status, _ := receipt.VerifySignature(got, keys); status == receipt.ProducerVerified {
				t.Fatal("verified invalid attestation")
			}
		})
	}
	// A different, valid serialization must verify against its own bytes.
	spaced := wrap(append(bytes.Clone(env.Payload), '\n'), true)
	got, err := receipt.ParseReceipt(spaced)
	if err != nil {
		t.Fatal(err)
	}
	if status, reasons := receipt.VerifySignature(got, keys); status != receipt.ProducerVerified {
		t.Fatalf("signature was not verified over the original bytes: %v", reasons)
	}
}

func TestReceiptAttestationPreservesNativeSignature(t *testing.T) {
	t.Parallel()
	inner, signKey := attestationKey(t)
	outer, exportKey := attestationKey(t)
	in := makePassingAcceptanceInput(t)
	in.Receipt.TraceCoverage = json.RawMessage(`{"covered":3}`)
	if err := receipt.NormalizeAndSeal(in.Receipt); err != nil {
		t.Fatal(err)
	}
	if err := receipt.SignReceipt(in.Receipt, signKey); err != nil {
		t.Fatal(err)
	}
	raw, err := receipt.ExportAttestation(in.Receipt, exportKey, "dsse")
	if err != nil {
		t.Fatal(err)
	}
	in.Receipt, err = receipt.ParseReceipt(raw)
	if err != nil {
		t.Fatal(err)
	}
	keys := map[string]ed25519.PublicKey{receipt.SHA256Digest(outer): outer}
	if status, _ := receipt.VerifySignature(in.Receipt, keys); status == receipt.ProducerVerified {
		t.Fatal("trusted envelope bypassed untrusted native signature")
	}
	keys[receipt.SHA256Digest(inner)] = inner
	in.TrustedProducer, _ = receipt.VerifySignature(in.Receipt, keys)
	result := receipt.EvaluateAcceptance(in)
	if !result.ChangeAccepted || result.SigningKeyID() != receipt.SHA256Digest(outer) {
		t.Fatalf("expected verified attestation from export key: %+v", result)
	}
	report, err := receipt.MapCompliance(in.Receipt, result, nil, "soc2")
	if err != nil {
		t.Fatal(err)
	}
	control := complianceControl(t, report, "soc2", "CC8.1-attestation")
	if !report.ChangeAccepted || control.Status != receipt.ComplianceSatisfied ||
		control.EvidenceRefs.KeyID != receipt.SHA256Digest(outer) || control.EvidenceRefs.TrustedProducer != receipt.ProducerVerified {
		t.Fatalf("expected evidence from the DSSE signer: %+v", control)
	}
	in.Receipt.Signature = nil
	if status, _ := receipt.VerifySignature(in.Receipt, keys); status == receipt.ProducerVerified {
		t.Fatal("stripped native signature retained trust")
	}
}

func TestReceiptAttestationIntegrityAndAcceptance(t *testing.T) {
	t.Parallel()
	pub, priv := attestationKey(t)
	in := makePassingAcceptanceInput(t)
	r := in.Receipt
	r.Verdict = model.VerifyVerdictFailed
	if _, err := receipt.ExportAttestation(r, priv, "dsse"); err == nil {
		t.Fatal("signed a tampered verdict")
	}
	if err := receipt.NormalizeAndSeal(r); err != nil {
		t.Fatal(err)
	}
	raw, err := receipt.ExportAttestation(r, priv, "dsse")
	if err != nil {
		t.Fatal(err)
	}
	in.Receipt, err = receipt.ParseReceipt(raw)
	if err != nil {
		t.Fatal(err)
	}
	in.TrustedProducer, _ = receipt.VerifySignature(in.Receipt, map[string]ed25519.PublicKey{receipt.SHA256Digest(pub): pub})
	if result := receipt.EvaluateAcceptance(in); result.ChangeAccepted || result.SignatureStatus != receipt.SignatureVerified || result.Verdict != model.VerifyVerdictFailed {
		t.Fatalf("expected signed failure to remain rejected: %+v", result)
	}
	r.HeadCommitSHA = "not-hex"
	if _, err := receipt.ExportAttestation(r, priv, "dsse"); err == nil {
		t.Fatal("signed an invalid Git digest")
	}
}
