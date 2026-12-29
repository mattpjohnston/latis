package receipt_test

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mattpjohnston/latis/internal/receipt"
)

func TestSignReceiptUsesDomainSeparatedCanonicalID(t *testing.T) {
	t.Parallel()

	privatePEM, publicPEM, id, err := receipt.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	priv, err := receipt.ParsePrivateKey(privatePEM)
	if err != nil {
		t.Fatal(err)
	}
	pub := priv.Public().(ed25519.PublicKey)
	if want := fmt.Sprintf("sha256:%x", sha256.Sum256(pub)); id != want {
		t.Fatalf("key ID = %q, want %q", id, want)
	}
	r := makeValidSealedReceipt(t)
	idBefore := r.ReceiptID
	if signErr := receipt.SignReceipt(r, priv); signErr != nil {
		t.Fatal(signErr)
	}
	if r.ReceiptID != idBefore || r.Signature.Algorithm != "ed25519" || r.Signature.KeyID != id {
		t.Fatalf("unexpected signed receipt ID or signature metadata: %q, %+v", r.ReceiptID, r.Signature)
	}
	value, err := base64.StdEncoding.DecodeString(r.Signature.Value)
	if err != nil {
		t.Fatal(err)
	}
	if !ed25519.Verify(pub, []byte("latis-receipt/v1\x00"+idBefore), value) {
		t.Fatal("signature is not valid for the v1 domain followed by the ASCII receipt ID")
	}

	publicPath := filepath.Join(t.TempDir(), "public.pem")
	writeTestPEM(t, publicPath, publicPEM)
	keys, err := receipt.LoadTrustedPublicKeys(publicPath)
	if err != nil || !pub.Equal(keys[id]) {
		t.Fatalf("load generated public key: %v", err)
	}
	encoded, err := receipt.CanonicalJSON(r)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := receipt.ParseReceipt(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if status, reasons := receipt.VerifySignature(parsed, keys); status != receipt.ProducerVerified || len(reasons) != 0 {
		t.Fatalf("VerifySignature = %q, %v", status, reasons)
	}
}

func TestVerifySignatureRejectsUntrustedAndModifiedReceipts(t *testing.T) {
	t.Parallel()

	r := makeValidSealedReceipt(t)
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	id := receipt.SHA256Digest(pub)
	trusted := map[string]ed25519.PublicKey{id: pub}
	if status, reasons := receipt.VerifySignature(r, nil); status != receipt.ProducerNotEstablished || reasons != nil {
		t.Fatalf("unsigned receipt without trust store returned %q, %v", status, reasons)
	}
	if status, reasons := receipt.VerifySignature(r, trusted); status != receipt.ProducerNotEstablished || len(reasons) == 0 {
		t.Fatalf("unsigned receipt with trust store returned %q, %v", status, reasons)
	}
	if signErr := receipt.SignReceipt(r, priv); signErr != nil {
		t.Fatal(signErr)
	}

	otherPub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		keys   map[string]ed25519.PublicKey
		change func(*testing.T, *receipt.Receipt)
		reason string
	}{
		{name: "unsupported algorithm", keys: trusted, change: func(_ *testing.T, r *receipt.Receipt) { r.Signature.Algorithm = "rsa" }, reason: "algorithm"},
		{name: "no trusted keys", reason: "untrusted"},
		{name: "unknown key", keys: map[string]ed25519.PublicKey{receipt.SHA256Digest(otherPub): otherPub}, reason: "untrusted"},
		{name: "wrong key under advertised ID", keys: map[string]ed25519.PublicKey{id: otherPub}, reason: "key_id does not match"},
		{name: "truncated trusted key", keys: map[string]ed25519.PublicKey{id: pub[:31]}, reason: "key_id does not match"},
		{name: "bad base64", keys: trusted, change: func(_ *testing.T, r *receipt.Receipt) {
			r.Signature.Value = strings.Repeat("!", 88)
		}, reason: "base64"},
		{name: "wrong signature length", keys: trusted, change: func(_ *testing.T, r *receipt.Receipt) {
			r.Signature.Value = base64.StdEncoding.EncodeToString(make([]byte, 65))
		}, reason: "length"},
		{name: "incorrect signature", keys: trusted, change: func(_ *testing.T, r *receipt.Receipt) {
			r.Signature.Value = base64.StdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))
		}, reason: "invalid Ed25519 receipt signature"},
		{name: "edited payload", keys: trusted, change: func(_ *testing.T, r *receipt.Receipt) { r.Repo = "elsewhere" }, reason: "receipt_id mismatch"},
		{name: "edited receipt ID", keys: trusted, change: func(_ *testing.T, r *receipt.Receipt) { r.ReceiptID = receipt.SHA256Digest(nil) }, reason: "receipt_id mismatch"},
		{name: "signature copied from a different receipt", keys: trusted, change: func(t *testing.T, r *receipt.Receipt) {
			r.Repo = "elsewhere"
			if err := receipt.NormalizeAndSeal(r); err != nil {
				t.Fatal(err)
			}
		}, reason: "invalid Ed25519 receipt signature"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			modified := *r
			sig := *r.Signature
			modified.Signature = &sig
			if tc.change != nil {
				tc.change(t, &modified)
			}
			status, reasons := receipt.VerifySignature(&modified, tc.keys)
			if status != receipt.ProducerNotEstablished || !strings.Contains(strings.Join(reasons, " "), tc.reason) {
				t.Fatalf("VerifySignature = %q, %v, want failure mentioning %q", status, reasons, tc.reason)
			}
		})
	}
}

func TestSignReceiptRequiresValidIntegrityAndPrivateKey(t *testing.T) {
	t.Parallel()

	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"unsealed edit", "truncated private key", "inconsistent private key"} {
		t.Run(name, func(t *testing.T) {
			r := makeValidSealedReceipt(t)
			key := bytes.Clone(priv)
			switch name {
			case "unsealed edit":
				r.ReceiptID = ""
			case "truncated private key":
				key = key[:31]
			case "inconsistent private key":
				key[ed25519.SeedSize] ^= 1
			}
			if err := receipt.SignReceipt(r, key); err == nil || r.Signature != nil {
				t.Fatalf("SignReceipt = %v, signature = %+v", err, r.Signature)
			}
		})
	}
}

func TestSignatureInvariantRejectsMissingOrCorruptedFields(t *testing.T) {
	t.Parallel()

	for _, sig := range []receipt.SignatureEntry{
		{Algorithm: "", KeyID: "id", Value: "value"},
		{Algorithm: "ed25519", KeyID: "", Value: "value"},
		{Algorithm: "ed25519", KeyID: "id", Value: ""},
		{Algorithm: "ed25519\x00", KeyID: "id", Value: "value"},
		{Algorithm: "ed25519", KeyID: "i\u2003d", Value: "value"},
		{Algorithm: "ed25519", KeyID: "id", Value: "val\nue"},
	} {
		r := makeValidSealedReceipt(t)
		r.Signature = &sig
		if err := r.ValidateInvariants(); err == nil {
			t.Errorf("ValidateInvariants accepted %+v", sig)
		}
	}
}

func TestTrustedKeyDirectoryLoadsMultipleKeys(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	var ids []string
	for _, name := range []string{"first.pem", "second.pem"} {
		_, pub, id, err := receipt.GenerateKeyPair()
		if err != nil {
			t.Fatal(err)
		}
		writeTestPEM(t, filepath.Join(dir, name), pub)
		ids = append(ids, id)
	}
	keys, err := receipt.LoadTrustedPublicKeys(dir)
	if err != nil || len(keys) != len(ids) {
		t.Fatalf("load multiple keys: %v", err)
	}
	for _, id := range ids {
		if len(keys[id]) != ed25519.PublicKeySize {
			t.Errorf("missing public key %s", id)
		}
	}
}

func TestTrustedKeyDirectoryLimitsPEMFiles(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	_, pub, _, err := receipt.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	writeTestPEM(t, filepath.Join(dir, "notes.txt"), nil)
	for i := range 64 {
		writeTestPEM(t, filepath.Join(dir, fmt.Sprintf("%d.pem", i)), pub)
	}
	if _, err := receipt.LoadTrustedPublicKeys(dir); err != nil {
		t.Fatalf("64 PEM files: %v", err)
	}
	writeTestPEM(t, filepath.Join(dir, "extra.pem"), pub)
	if keys, err := receipt.LoadTrustedPublicKeys(dir); keys != nil || err == nil || !strings.Contains(err.Error(), "64") {
		t.Fatalf("65 PEM files: got %d keys, error %v", len(keys), err)
	}
}

func TestTrustedKeyDirectoryRejectsInvalidEntries(t *testing.T) {
	t.Parallel()

	_, publicPEM, id, err := receipt.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "other.pem")
	writeTestPEM(t, outside, publicPEM)
	foreign, err := ecdh.X25519().GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(foreign.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		data []byte
	}{
		{name: "duplicate key", data: publicPEM},
		{name: "bad key", data: []byte("not a PEM")},
		{name: "trailing block", data: bytes.Repeat(publicPEM, 2)},
		{name: "wrong key type", data: pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})},
		{name: "symlink outside trust directory"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			writeTestPEM(t, filepath.Join(dir, "good.pem"), publicPEM)
			writeTestPEM(t, filepath.Join(dir, "ignored.txt"), []byte("not a PEM"))
			second := filepath.Join(dir, "second.pem")
			if tc.data != nil {
				writeTestPEM(t, second, tc.data)
			} else if err := os.Symlink(outside, second); err != nil {
				t.Fatal(err)
			}
			keys, err := receipt.LoadTrustedPublicKeys(dir)
			if tc.name == "duplicate key" {
				if err != nil || len(keys) != 1 || len(keys[id]) != ed25519.PublicKeySize {
					t.Fatalf("identical keys should deduplicate: %v", err)
				}
			} else if err == nil || keys != nil {
				t.Fatalf("invalid directory was accepted: %v", err)
			}
		})
	}
}

func TestTrustedKeyPathIsConfinedToOpenRoot(t *testing.T) {
	t.Parallel()

	_, pub, _, err := receipt.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	outside := t.TempDir()
	writeTestPEM(t, filepath.Join(outside, "outside.pem"), pub)
	base := t.TempDir()
	if linkErr := os.Symlink(outside, filepath.Join(base, "escape")); linkErr != nil {
		t.Fatal(linkErr)
	}
	if _, loadErr := receipt.LoadTrustedPublicKeys(filepath.Join(base, "escape")); loadErr == nil {
		t.Fatal("accepted a symlink trust directory")
	}
	root, err := os.OpenRoot(base)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	writeTestPEM(t, filepath.Join(base, "inside.pem"), pub)
	if keys, err := receipt.LoadTrustedPublicKeysInRoot(root, "."); len(keys) != 1 || err != nil {
		t.Fatalf("load keys from confined root directory: %v", err)
	}
	for _, path := range []string{"escape", "escape/outside.pem", filepath.Join(outside, "outside.pem")} {
		if _, err := receipt.LoadTrustedPublicKeysInRoot(root, path); err == nil {
			t.Errorf("accepted key path outside root: %q", path)
		}
	}
}

func TestPrivateKeyRejectsOtherAlgorithmsAndTrailingData(t *testing.T) {
	t.Parallel()

	privatePEM, _, _, err := receipt.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(privatePEM)
	// X25519 and Ed25519 use the same seed length but different identifiers.
	other, keyErr := ecdh.X25519().GenerateKey(nil)
	if keyErr != nil {
		t.Fatal(keyErr)
	}
	der, marshalErr := x509.MarshalPKCS8PrivateKey(other)
	if marshalErr != nil {
		t.Fatal(marshalErr)
	}
	if _, err := receipt.ParsePrivateKey(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})); err == nil {
		t.Fatal("accepted X25519 as Ed25519")
	}
	block.Bytes = append(block.Bytes, 0)
	if _, err := receipt.ParsePrivateKey(pem.EncodeToMemory(block)); err == nil {
		t.Fatal("accepted trailing DER data inside private key")
	}
	if _, err := receipt.ParsePrivateKey(append(privatePEM, 'x')); err == nil {
		t.Fatal("accepted text after the private key PEM block")
	}
}

func writeTestPEM(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}
