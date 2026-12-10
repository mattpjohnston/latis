package scanner_test

import (
	"testing"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/scanner"
)

var fuzzScanPaths = [10]string{
	"src/app.go",
	"src/app.py",
	"src/App.java",
	"src/app.ts",
	"nginx/site.conf",
	"k8s/deploy.yaml",
	"infra/main.tf",
	"certs/leaf.pem",
	"etc/ssh/sshd_config",
	"deploy/Dockerfile",
}

func FuzzScanFileBytes(f *testing.F) {
	pol, err := policy.Default(string(policy.ProfileNSAHybrid2026))
	if err != nil {
		f.Fatal(err)
	}

	seeds := []struct {
		extIdx uint8
		data   string
	}{
		{0, "package app\nimport (\n\t\"crypto/tls\"\n\t\"crypto/rsa\"\n\t\"crypto/rand\"\n)\nfunc f() { _ = &tls.Config{MinVersion: tls.VersionTLS12}; _, _ = rsa.GenerateKey(rand.Reader, 2048) }\n"},
		{1, "import jwt\nfrom cryptography.hazmat.primitives.asymmetric import rsa\nkey = rsa.generate_private_key(public_exponent=65537, key_size=2048)\njwt.encode({}, key, algorithm=\"ES256\")\n"},
		{2, "import java.security.KeyPairGenerator;\nclass App { void f() throws Exception { KeyPairGenerator kpg = KeyPairGenerator.getInstance(\"RSA\"); kpg.initialize(2048); } }\n"},
		{3, "import { generateKeyPairSync } from 'crypto';\ngenerateKeyPairSync('rsa', { modulusLength: 2048 });\n"},
		{4, "server {\n  listen 443 ssl;\n  ssl_protocols TLSv1.2 TLSv1.3;\n  ssl_ecdh_curve prime256v1:X25519;\n}\n"},
		{5, "apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata:\n  name: web\n  annotations:\n    alb.ingress.kubernetes.io/ssl-policy: ELBSecurityPolicy-2016-08\n"},
		{6, "resource \"aws_lb_listener\" \"https\" {\n  protocol = \"HTTPS\"\n  port = 443\n}\nresource \"aws_kms_key\" \"k\" {\n  customer_master_key_spec = \"RSA_2048\"\n}\n"},
		{7, "-----BEGIN CERTIFICATE-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA\n-----END CERTIFICATE-----\n"},
		{8, "Port 22\nKexAlgorithms curve25519-sha256,diffie-hellman-group14-sha256\nHostKeyAlgorithms ssh-rsa,ecdsa-sha2-nistp256\nPubkeyAcceptedAlgorithms ssh-ed25519\n"},
		{9, "FROM alpine:3.19\nRUN apk add openssl=3.0.13-r0\n"},
		// Edge cases: empty and malformed bytes across extensions.
		{0, ""},
		{4, "server { {{{"},
		{7, "not a pem"},
		{8, "\x00\xff\xfeInclude ../../../etc/passwd\n"},
	}

	for _, s := range seeds {
		f.Add(s.extIdx, []byte(s.data))
	}

	f.Fuzz(func(t *testing.T, extIdx uint8, data []byte) {
		if len(data) > 64*1024 {
			return
		}
		rel := fuzzScanPaths[int(extIdx)%len(fuzzScanPaths)]
		var assets []model.Asset
		fp, certs := scanner.ScanFileBytes(rel, data, pol, &assets)
		if certs < 0 {
			t.Fatalf("ScanFileBytes(%q) returned negative cert count %d", rel, certs)
		}
		for i, finding := range fp.Findings {
			if invErr := finding.ValidateInvariants(); invErr != nil {
				t.Fatalf("ScanFileBytes(%q) finding[%d] violated invariants: %v (finding=%+v)", rel, i, invErr, finding)
			}
		}
		for i, asset := range assets {
			if invErr := asset.ValidateInvariants(); invErr != nil {
				t.Fatalf("ScanFileBytes(%q) asset[%d] violated invariants: %v (asset=%+v)", rel, i, invErr, asset)
			}
		}
	})
}
