package receipt_test

import (
	"bytes"
	"crypto/ed25519"
	"strings"
	"testing"

	"github.com/mattpjohnston/latis/internal/receipt"
)

func FuzzParseReceipt(f *testing.F) {
	validSeed := `{
		"schema": "latis-receipt/v1",
		"receipt_id": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
		"provenance_class": "independently_verified",
		"evaluation_timestamp": "2026-04-01T12:00:00Z",
		"policy": "nist-2030",
		"policy_digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"pack": "pqc",
		"base_sha": "1111111111111111111111111111111111111111",
		"head_commit_sha": "2222222222222222222222222222222222222222",
		"head_tree_sha": "3333333333333333333333333333333333333333",
		"execution_context": {"mode": "passive", "semantics_version": "1", "has_environmental_checks": false},
		"checks": [{"name": "diff-gate", "passed": true, "outcome": "passed", "evidence_method": "deterministic_git_tree"}],
		"checks_digest": "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		"verdict": "passed"
	}`

	f.Add([]byte(validSeed))
	f.Add([]byte(`{}`))
	f.Add([]byte(`null`))
	f.Add([]byte(`{"schema":"latis-receipt/v1","schema":"latis-receipt/v1"}`))
	f.Add([]byte(`{"schema":"latis-receipt/v1","unknown":1}`))
	f.Add([]byte("{\"schema\":\"latis-receipt/v1\"}\x00"))
	f.Add([]byte(`{"schema":"latis-receipt/v1"} {"extra":true}`))
	f.Add([]byte(`{"schema":"latis-receipt/v1","challenger":{"authoritative":true,"verdict":"confirmed"}}`))
	f.Add([]byte(strings.Repeat("[", 600) + strings.Repeat("]", 600)))

	f.Fuzz(func(t *testing.T, data []byte) {
		r, err := receipt.ParseReceipt(data)
		if err != nil {
			return
		}
		if bytes.IndexByte(data, 0) >= 0 {
			t.Fatalf("ParseReceipt accepted input containing NUL byte")
		}
		if invErr := r.ValidateInvariants(); invErr != nil {
			t.Fatalf("parsed receipt failed ValidateInvariants: %v", invErr)
		}
		if r.Challenger != nil && r.Challenger.Authoritative {
			t.Fatalf("ParseReceipt accepted authoritative challenger")
		}
		canonical, canonErr := receipt.CanonicalJSON(r)
		if canonErr != nil {
			t.Fatalf("CanonicalJSON failed on parsed receipt: %v", canonErr)
		}
		reparsed, reparseErr := receipt.ParseReceipt(canonical)
		if reparseErr != nil {
			t.Fatalf("ParseReceipt failed on canonical output: %v", reparseErr)
		}
		canonical2, canonErr2 := receipt.CanonicalJSON(reparsed)
		if canonErr2 != nil {
			t.Fatalf("second CanonicalJSON failed: %v", canonErr2)
		}
		if !bytes.Equal(canonical, canonical2) {
			t.Fatalf("CanonicalJSON is not idempotent")
		}
		status1, _ := receipt.VerifyIntegrity(r)
		status2, _ := receipt.VerifyIntegrity(reparsed)
		if status1 != status2 {
			t.Fatalf("VerifyIntegrity changed across canonical round-trip: %q != %q", status1, status2)
		}
	})
}

func FuzzVerifySignedReceipt(f *testing.F) {
	priv := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	pub := priv.Public().(ed25519.PublicKey)
	trusted := map[string]ed25519.PublicKey{receipt.SHA256Digest(pub): pub}
	f.Add(uint8(0), "ed25519")
	f.Add(uint8(1), "sha256:unexpected")
	f.Add(uint8(2), "aGVsbG8=")
	f.Add(uint8(3), "different-receipt")
	f.Add(uint8(4), "sha256:unexpected")
	f.Fuzz(func(t *testing.T, field uint8, value string) {
		r := makeValidSealedReceipt(t)
		if err := receipt.SignReceipt(r, priv); err != nil {
			t.Fatal(err)
		}
		var target *string
		switch field % 5 {
		case 0:
			target = &r.Signature.Algorithm
		case 1:
			target = &r.Signature.KeyID
		case 2:
			target = &r.Signature.Value
		case 3:
			target = &r.Repo
		case 4:
			target = &r.ReceiptID
		}
		unchanged := *target == value
		*target = value
		status, reasons := receipt.VerifySignature(r, trusted)
		if unchanged {
			if status != receipt.ProducerVerified || len(reasons) != 0 {
				t.Fatalf("unmodified signed receipt was rejected: %s, %v", status, reasons)
			}
		} else if status != receipt.ProducerNotEstablished || len(reasons) == 0 {
			t.Fatalf("modified signed receipt passed without rejection: %s, %v", status, reasons)
		}
	})
}
