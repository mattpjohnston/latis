package receipt

import (
	"bytes"
	"crypto/ed25519"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

const (
	signatureAlgorithm = "ed25519"
	privateKeyPEMType  = "PRIVATE KEY"
	publicKeyPEMType   = "PUBLIC KEY"
	maxTrustedKeyFiles = 64

	// MaxKeyPEMBytes caps the size of a key PEM file.
	MaxKeyPEMBytes = 16 * 1024
)

// GenerateKeyPair returns an Ed25519 PKCS#8 private key PEM, PKIX public key PEM,
// and the SHA-256 digest of the raw public key.
func GenerateKeyPair() (privatePEM, publicPEM []byte, keyID string, err error) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		return nil, nil, "", fmt.Errorf("generate Ed25519 key: %w", err)
	}
	privateDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, nil, "", fmt.Errorf("marshal Ed25519 private key: %w", err)
	}
	publicDER, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, nil, "", fmt.Errorf("marshal Ed25519 public key: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: privateKeyPEMType, Bytes: privateDER}),
		pem.EncodeToMemory(&pem.Block{Type: publicKeyPEMType, Bytes: publicDER}), SHA256Digest(pub), nil
}

// ParsePrivateKey accepts a single canonical, unencrypted PKCS#8 Ed25519 key
// without optional attributes, as emitted by x509.MarshalPKCS8PrivateKey.
func ParsePrivateKey(data []byte) (ed25519.PrivateKey, error) {
	der, err := decodeKeyPEM(data, privateKeyPEMType)
	if err != nil {
		return nil, err
	}
	// RFC 8410 places the seed last in this encoding. Require the *entire*
	// DER to match Go's encoding of that candidate seed. This also avoids
	// linking private key parsers for algorithms we never accept.
	if len(der) < ed25519.SeedSize {
		return nil, errors.New("truncated Ed25519 private key")
	}
	priv := ed25519.NewKeyFromSeed(der[len(der)-ed25519.SeedSize:])
	canonical, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil || subtle.ConstantTimeCompare(der, canonical) != 1 {
		return nil, errors.New("expected a canonical PKCS#8 Ed25519 private key without attributes")
	}
	return priv, nil
}

func decodeKeyPEM(data []byte, blockType string) ([]byte, error) {
	if len(data) > MaxKeyPEMBytes {
		return nil, fmt.Errorf("key PEM exceeds %d bytes", MaxKeyPEMBytes)
	}
	data = bytes.TrimSpace(data)
	block, rest := pem.Decode(data)
	// pem.Decode can skip preamble text or malformed blocks.
	if block == nil || block.Type != blockType || len(block.Headers) != 0 ||
		!bytes.HasPrefix(data, []byte("-----BEGIN "+blockType+"-----")) ||
		bytes.Count(data, []byte("-----BEGIN ")) != 1 || len(bytes.TrimSpace(rest)) != 0 {
		return nil, fmt.Errorf("expected a single %s PEM block", blockType)
	}
	return block.Bytes, nil
}

// signaturePayload is UTF-8 "latis-receipt/v1\x00" followed immediately by the
// canonical receipt_id's ASCII bytes ("sha256:" and 64 lowercase hex digits).
// There is no terminating NUL or newline.
func signaturePayload(receiptID string) []byte {
	return []byte(SchemaVersion + "\x00" + receiptID)
}

func checkSigningInput(r *Receipt, priv ed25519.PrivateKey) error {
	if status, reasons := VerifyIntegrity(r); status != IntegrityValid {
		return fmt.Errorf("cannot sign receipt with invalid integrity: %s", strings.Join(reasons, "; "))
	}
	if r.dsse != nil {
		return errors.New("expected a latis-receipt/v1 input, got an attestation")
	}
	if len(priv) != ed25519.PrivateKeySize || !priv.Equal(ed25519.NewKeyFromSeed(priv.Seed())) {
		return errors.New("invalid Ed25519 private key")
	}
	return nil
}

// SignReceipt signs the canonical ID of an intact receipt and replaces its signature.
func SignReceipt(r *Receipt, priv ed25519.PrivateKey) error {
	if err := checkSigningInput(r, priv); err != nil {
		return err
	}
	pub := priv.Public().(ed25519.PublicKey)
	sig := ed25519.Sign(priv, signaturePayload(r.ReceiptID))
	r.Signature = &SignatureEntry{
		Algorithm: signatureAlgorithm,
		KeyID:     SHA256Digest(pub),
		Value:     base64.StdEncoding.EncodeToString(sig),
	}
	return nil
}

// LoadTrustedPublicKeys loads a single PKIX Ed25519 PEM file or every .pem
// file directly inside a directory. The selected path and each key file must
// be real filesystem entries. A directory must contain at least one key.
func LoadTrustedPublicKeys(path string) (map[string]ed25519.PublicKey, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("trusted public key path is required")
	}
	dir, leaf := filepath.Split(filepath.Clean(path))
	if leaf == "" {
		leaf = "."
	}
	if dir == "" {
		dir = "."
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("open trusted public key parent: %w", err)
	}
	defer func() { _ = root.Close() }()
	return LoadTrustedPublicKeysInRoot(root, leaf)
}

// LoadTrustedPublicKeysInRoot confines trust-store access to an already opened
// root. Path must be relative to root and follows LoadTrustedPublicKeys rules.
func LoadTrustedPublicKeysInRoot(root *os.Root, path string) (map[string]ed25519.PublicKey, error) {
	info, err := root.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("stat trusted public key path: %w", err)
	}
	names := []string{path}
	switch {
	case info.IsDir():
		dir, err := root.OpenRoot(path)
		if err != nil {
			return nil, fmt.Errorf("open trusted public key directory: %w", err)
		}
		defer func() { _ = dir.Close() }()
		opened, err := dir.Stat(".")
		if err != nil || !os.SameFile(info, opened) {
			return nil, errors.New("trusted public key directory changed during open")
		}
		root = dir
		listing, err := root.Open(".")
		if err != nil {
			return nil, fmt.Errorf("list trusted public keys: %w", err)
		}
		defer func() { _ = listing.Close() }()
		names = nil
		for {
			entries, err := listing.Readdirnames(maxTrustedKeyFiles + 1)
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				return nil, fmt.Errorf("list trusted public keys: %w", err)
			}
			for _, name := range entries {
				if filepath.Ext(name) != ".pem" {
					continue
				}
				if len(names) == maxTrustedKeyFiles {
					return nil, fmt.Errorf("trusted public key directory exceeds %d .pem files", maxTrustedKeyFiles)
				}
				names = append(names, name)
			}
		}
		slices.Sort(names)
	case !info.Mode().IsRegular():
		return nil, errors.New("trusted public key path must be a regular PEM file or a real directory")
	}
	if len(names) == 0 {
		return nil, errors.New("trusted public key directory contains no .pem keys")
	}
	trusted := make(map[string]ed25519.PublicKey, len(names))
	for _, name := range names {
		pub, err := readPublicKey(root, name)
		if err != nil {
			return nil, fmt.Errorf("load trusted public key %q: %w", name, err)
		}
		id := SHA256Digest(pub)
		if existing, ok := trusted[id]; ok && !existing.Equal(pub) {
			return nil, fmt.Errorf("conflicting trusted public keys with key_id %q", id)
		}
		trusted[id] = pub
	}
	return trusted, nil
}

func readPublicKey(root *os.Root, name string) (ed25519.PublicKey, error) {
	info, err := root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("trusted public key must be a regular file")
	}
	file, err := root.Open(name)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	opened, err := file.Stat()
	if err != nil || !os.SameFile(info, opened) {
		return nil, errors.New("trusted public key file changed during open")
	}
	data, err := io.ReadAll(io.LimitReader(file, MaxKeyPEMBytes+1))
	if err != nil {
		return nil, err
	}
	der, err := decodeKeyPEM(data, publicKeyPEMType)
	if err != nil {
		return nil, err
	}
	key, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, fmt.Errorf("parse PKIX public key: %w", err)
	}
	pub, ok := key.(ed25519.PublicKey)
	if !ok || len(pub) != ed25519.PublicKeySize {
		return nil, errors.New("public key must be Ed25519")
	}
	canonical, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil || !bytes.Equal(canonical, der) {
		return nil, errors.New("expected a canonical PKIX Ed25519 public key")
	}
	return pub, nil
}

// VerifySignature establishes producer trust only after validating receipt
// integrity and verifying all supplied signatures against caller-selected keys.
func VerifySignature(r *Receipt, trusted map[string]ed25519.PublicKey) (TrustedProducerStatus, []string) {
	if r == nil {
		return ProducerNotEstablished, []string{"cannot verify signature on a nil receipt"}
	}
	sig := r.Signature
	if sig == nil && r.dsse == nil {
		if len(trusted) == 0 {
			return ProducerNotEstablished, nil
		}
		return ProducerNotEstablished, []string{"receipt has no signature"}
	}
	if status, reasons := VerifyIntegrity(r); status != IntegrityValid {
		return ProducerNotEstablished, reasons
	}
	if r.dsse != nil {
		status, reasons := r.dsse.verify(trusted)
		if status != ProducerVerified || sig == nil {
			return status, reasons
		}
		// A valid envelope cannot rescue a rejected signature inside it.
	}
	if sig.Algorithm != signatureAlgorithm {
		return ProducerNotEstablished, []string{fmt.Sprintf("unsupported receipt signature algorithm %q", sig.Algorithm)}
	}
	if len(sig.Value) != base64.StdEncoding.EncodedLen(ed25519.SignatureSize) {
		return ProducerNotEstablished, []string{"invalid receipt signature length"}
	}
	value, err := base64.StdEncoding.Strict().DecodeString(sig.Value)
	if err != nil {
		return ProducerNotEstablished, []string{"invalid base64 receipt signature"}
	}
	if len(value) != ed25519.SignatureSize {
		return ProducerNotEstablished, []string{"invalid Ed25519 receipt signature length"}
	}
	pub, ok := trusted[sig.KeyID]
	if !ok {
		return ProducerNotEstablished, []string{fmt.Sprintf("untrusted receipt signature key_id %q", sig.KeyID)}
	}
	if len(pub) != ed25519.PublicKeySize || SHA256Digest(pub) != sig.KeyID {
		return ProducerNotEstablished, []string{"receipt signature key_id does not match the trusted public key"}
	}
	if !ed25519.Verify(pub, signaturePayload(r.ReceiptID), value) {
		return ProducerNotEstablished, []string{"invalid Ed25519 receipt signature"}
	}
	return ProducerVerified, nil
}
