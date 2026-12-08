package verify_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/mattpjohnston/latis/internal/verify"
)

func TestLoopbackSelfTest(t *testing.T) {
	pqcRes, classicRes, err := verify.LoopbackSelfTest(t.Context())
	if err != nil {
		t.Fatalf("loopback self-test failed: %v", err)
	}
	if pqcRes.Error != "" {
		t.Fatalf("unexpected PQC probe error: %s", pqcRes.Error)
	}
	if !pqcRes.PQCKEXActive {
		t.Fatalf("expected PQC KEX active, got group=%s (%d)", pqcRes.NegotiatedGroup, pqcRes.NegotiatedGroupID)
	}
	if pqcRes.ClassicalFallback {
		t.Fatalf("expected classical fallback disabled on PQC-only loopback listener")
	}
	if pqcRes.TLS12DowngradeAllowed {
		t.Fatalf("expected TLS 1.2 downgrade disabled on TLS 1.3-only PQC loopback listener")
	}
	if len(pqcRes.PeerCertChain) != 1 || len(pqcRes.PeerCertChainDER) != 1 {
		t.Fatalf("expected 1 cert in loopback peer chain, got summaries=%d der=%d", len(pqcRes.PeerCertChain), len(pqcRes.PeerCertChainDER))
	}
	if classicRes.Error != "" {
		t.Fatalf("unexpected classical probe error: %s", classicRes.Error)
	}
	if classicRes.PQCKEXActive {
		t.Fatalf("expected classical downgrade listener to report pqc_kex_active=false, got group=%s", classicRes.NegotiatedGroup)
	}
	if classicRes.TLS12DowngradeAllowed {
		t.Fatalf("expected TLS 1.2 downgrade disabled on TLS 1.3-only classical loopback listener")
	}
}

func TestProbeTLSCapturesFullCertChain(t *testing.T) {
	ctx := t.Context()
	certChain := generateTwoCertChain(t)

	ln := startLoopbackTLSServer(t, &tls.Config{
		Certificates:     []tls.Certificate{certChain},
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
	})

	res := verify.ProbeTLS(ctx, ln.Addr().String(), true, 3*time.Second)
	if res.Error != "" {
		t.Fatalf("unexpected probe error: %s", res.Error)
	}
	if len(res.PeerCertChain) != 2 {
		t.Fatalf("expected 2 certificates in PeerCertChain, got %d: %+v", len(res.PeerCertChain), res.PeerCertChain)
	}
	if len(res.PeerCertChainDER) != 2 {
		t.Fatalf("expected 2 DER blobs in PeerCertChainDER, got %d", len(res.PeerCertChainDER))
	}

	leaf := res.PeerCertChain[0]
	inter := res.PeerCertChain[1]
	if leaf.Position != 0 || leaf.Subject != "CN=leaf.latis.local" || leaf.Issuer != "CN=intermediate.latis.local" || leaf.KeyAlgo != "ECDSA-P-384" {
		t.Fatalf("unexpected leaf summary: %+v", leaf)
	}
	if leaf.SigAlgo == "" {
		t.Fatalf("expected non-empty leaf SigAlgo: %+v", leaf)
	}
	if inter.Position != 1 || inter.Subject != "CN=intermediate.latis.local" || inter.KeyAlgo != "RSA-2048" {
		t.Fatalf("unexpected intermediate summary: %+v", inter)
	}
	if inter.SigAlgo == "" {
		t.Fatalf("expected non-empty intermediate SigAlgo: %+v", inter)
	}
	// Backwards-compatible leaf fields remain populated.
	if res.PeerCertSubject != leaf.Subject || res.PeerCertAlgo != leaf.KeyAlgo || len(res.PeerCertDER) == 0 {
		t.Fatalf("backwards-compatible leaf fields mismatch: subject=%q algo=%q derLen=%d", res.PeerCertSubject, res.PeerCertAlgo, len(res.PeerCertDER))
	}
}

func TestProbeTLSTLS12DowngradeDetection(t *testing.T) {
	ctx := t.Context()
	certChain := generateTwoCertChain(t)

	tls12And13Ln := startLoopbackTLSServer(t, &tls.Config{
		Certificates:     []tls.Certificate{certChain},
		MinVersion:       tls.VersionTLS12, // latis-exempt: intentional TLS 1.2 downgrade test fixture
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
	})
	tls13OnlyLn := startLoopbackTLSServer(t, &tls.Config{
		Certificates:     []tls.Certificate{certChain},
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
	})

	downgradeRes := verify.ProbeTLS(ctx, tls12And13Ln.Addr().String(), true, 3*time.Second)
	if downgradeRes.Error != "" {
		t.Fatalf("unexpected downgrade probe error: %s", downgradeRes.Error)
	}
	if downgradeRes.TLSVersion != "TLS 1.3" {
		t.Fatalf("expected primary negotiation TLS 1.3, got %s", downgradeRes.TLSVersion)
	}
	if !downgradeRes.TLS12DowngradeAllowed {
		t.Fatalf("expected TLS12DowngradeAllowed=true on TLS 1.2+1.3 listener, got false")
	}

	strictRes := verify.ProbeTLS(ctx, tls13OnlyLn.Addr().String(), true, 3*time.Second)
	if strictRes.Error != "" {
		t.Fatalf("unexpected strict probe error: %s", strictRes.Error)
	}
	if strictRes.TLSVersion != "TLS 1.3" {
		t.Fatalf("expected primary negotiation TLS 1.3, got %s", strictRes.TLSVersion)
	}
	if strictRes.TLS12DowngradeAllowed {
		t.Fatalf("expected TLS12DowngradeAllowed=false on TLS 1.3-only listener, got true")
	}
}

func startLoopbackTLSServer(t *testing.T, cfg *tls.Config) net.Listener {
	t.Helper()
	ctx := t.Context()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			if tc, ok := c.(*tls.Conn); ok {
				_ = tc.HandshakeContext(ctx)
			}
			_ = c.Close()
		}
	}()
	return ln
}

func generateTwoCertChain(t *testing.T) tls.Certificate {
	t.Helper()
	caKey, err := rsa.GenerateKey(rand.Reader, 2048) // latis-exempt: intentional weak intermediate CA test fixture
	if err != nil {
		t.Fatalf("generate RSA intermediate key: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(100),
		Subject:               pkix.Name{CommonName: "intermediate.latis.local"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create intermediate cert: %v", err)
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("generate P-384 leaf key: %v", err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(101),
		Subject:      pkix.Name{CommonName: "leaf.latis.local"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caTmpl, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create leaf cert: %v", err)
	}
	return tls.Certificate{
		Certificate: [][]byte{leafDER, caDER},
		PrivateKey:  leafKey,
	}
}
