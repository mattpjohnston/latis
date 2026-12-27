package verify_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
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
	if pqcRes.ClientFlightBytes <= 0 || pqcRes.ServerFlightBytes <= 0 || pqcRes.TotalHandshakeBytes != pqcRes.ClientFlightBytes+pqcRes.ServerFlightBytes {
		t.Fatalf("expected positive flight byte counters, got client=%d server=%d total=%d", pqcRes.ClientFlightBytes, pqcRes.ServerFlightBytes, pqcRes.TotalHandshakeBytes)
	}
	if pqcRes.CertChainBytes <= 0 || pqcRes.ServerFlightSegmentsEst < 1 || pqcRes.FlightMTURisk != "low" {
		t.Fatalf("unexpected loopback flight metrics: chain=%d segs=%d risk=%q", pqcRes.CertChainBytes, pqcRes.ServerFlightSegmentsEst, pqcRes.FlightMTURisk)
	}
	if len(pqcRes.ServerExtensions) == 0 {
		t.Fatalf("expected parsed ServerHello extensions on TLS 1.3 loopback, got none")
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

func TestParseServerHelloExtensionsMTCAndCompression(t *testing.T) {
	// Build a synthetic TLS 1.3 ServerHello record with supported_versions (0x002b),
	// key_share (0x0033), compress_certificate (0x001b), and trust_anchors (0xca34).
	var exts []byte
	addExt := func(id uint16, payload []byte) {
		exts = append(exts, byte(id>>8), byte(id), byte(len(payload)>>8), byte(len(payload)))
		exts = append(exts, payload...)
	}
	addExt(verify.TLSExtSupportedVersions, []byte{0x03, 0x04})
	addExt(verify.TLSExtKeyShare, []byte{0x11, 0xec, 0x00, 0x02, 0xaa, 0xbb})
	addExt(verify.TLSExtCompressCertificate, []byte{0x00, 0x02})
	addExt(verify.TLSExtTrustAnchors, []byte{0x00, 0x03, 0x01, 0x02, 0x03})

	var body []byte
	body = append(body, 0x03, 0x03) // legacy_version TLS 1.2
	body = append(body, make([]byte, 32)...)
	body = append(body, 0x00)       // session_id length 0
	body = append(body, 0x13, 0x01) // TLS_AES_128_GCM_SHA256
	body = append(body, 0x00)       // compression method null
	body = append(body, byte(len(exts)>>8), byte(len(exts)))
	body = append(body, exts...)

	hs := make([]byte, 4+len(body))
	hs[0] = 0x02 // server_hello
	hs[1] = byte(len(body) >> 16)
	hs[2] = byte(len(body) >> 8)
	hs[3] = byte(len(body))
	copy(hs[4:], body)

	rec := make([]byte, 5+len(hs))
	rec[0] = 0x16 // Handshake
	rec[1] = 0x03
	rec[2] = 0x03
	rec[3] = byte(len(hs) >> 8)
	rec[4] = byte(len(hs))
	copy(rec[5:], hs)

	got := verify.ParseServerHelloExtensions(rec)
	want := []uint16{
		verify.TLSExtSupportedVersions,
		verify.TLSExtKeyShare,
		verify.TLSExtCompressCertificate,
		verify.TLSExtTrustAnchors,
	}
	if len(got) != len(want) {
		t.Fatalf("ParseServerHelloExtensions = %x, want %x", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("ext[%d] = 0x%04x, want 0x%04x", i, got[i], want[i])
		}
	}
	if verify.FormatTLSExtensionID(verify.TLSExtTrustAnchors) != "trust_anchors" {
		t.Fatalf("expected trust_anchors for 0xca34")
	}
	if verify.FormatTLSExtensionID(verify.TLSExtCompressCertificate) != "compress_certificate" {
		t.Fatalf("expected compress_certificate for 0x001b")
	}

	// Prepend a TLS 1.3 HelloRetryRequest record (RFC 8446 sentinel random) with only key_share;
	// ParseServerHelloExtensions must skip HRR and return the real ServerHello's 4 extensions.
	hrrRandom := []byte{
		0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11,
		0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
		0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e,
		0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
	}
	var hrrBody []byte
	hrrBody = append(hrrBody, 0x03, 0x03)
	hrrBody = append(hrrBody, hrrRandom...)
	hrrBody = append(hrrBody, 0x00, 0x13, 0x01, 0x00, 0x00, 0x06, 0x00, 0x2b, 0x00, 0x02, 0x03, 0x04)
	hrrHS := make([]byte, 4+len(hrrBody))
	hrrHS[0] = 0x02
	hrrHS[1] = byte(len(hrrBody) >> 16)
	hrrHS[2] = byte(len(hrrBody) >> 8)
	hrrHS[3] = byte(len(hrrBody))
	copy(hrrHS[4:], hrrBody)
	hrrRec := make([]byte, 5+len(hrrHS))
	hrrRec[0] = 0x16
	hrrRec[1] = 0x03
	hrrRec[2] = 0x03
	hrrRec[3] = byte(len(hrrHS) >> 8)
	hrrRec[4] = byte(len(hrrHS))
	copy(hrrRec[5:], hrrHS)

	combined := append(append([]byte(nil), hrrRec...), rec...)
	gotAfterHRR := verify.ParseServerHelloExtensions(combined)
	if len(gotAfterHRR) != len(want) {
		t.Fatalf("expected HRR to be skipped and real ServerHello parsed, got %x", gotAfterHRR)
	}
}

func TestProbeTLSLargeFlightMTURisk(t *testing.T) {
	// Generate a 4-certificate RSA-4096 chain so ServerFlightBytes > 4096 bytes.
	key, err := rsa.GenerateKey(rand.Reader, 4096)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "large-flight.latis.local"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	largeChain := tls.Certificate{
		Certificate: [][]byte{der, der, der, der},
		PrivateKey:  key,
	}

	ln := startLoopbackTLSServer(t, &tls.Config{
		Certificates:     []tls.Certificate{largeChain},
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
	})

	res := verify.ProbeTLS(t.Context(), ln.Addr().String(), true, 3*time.Second)
	if res.Error != "" {
		t.Fatalf("unexpected probe error: %s", res.Error)
	}
	if res.ServerFlightBytes < 4096 {
		t.Fatalf("expected ServerFlightBytes >= 4096 for large chain, got %d", res.ServerFlightBytes)
	}
	if res.FlightMTURisk != "moderate" && res.FlightMTURisk != "high" {
		t.Fatalf("expected moderate or high FlightMTURisk, got %q (bytes=%d)", res.FlightMTURisk, res.ServerFlightBytes)
	}
	if res.ServerFlightSegmentsEst < 3 {
		t.Fatalf("expected >= 3 TCP MSS segments, got %d", res.ServerFlightSegmentsEst)
	}
}

func TestProbeTLSCleartextDetection(t *testing.T) {
	ctx := t.Context()

	t.Run("plain_http_server_sets_cleartext_observed", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		res := verify.ProbeTLS(ctx, srv.Listener.Addr().String(), false, 2*time.Second)
		if res.Error == "" {
			t.Fatalf("expected TLS handshake error against plain HTTP server, got %+v", res)
		}
		if !res.TCPConnected {
			t.Fatalf("expected TCPConnected=true for plain HTTP server, got %+v", res)
		}
		if !res.CleartextObserved {
			t.Fatalf("expected CleartextObserved=true for plain HTTP server, got %+v", res)
		}
	})

	t.Run("non_http_record_header_verified_via_head_probe", func(t *testing.T) {
		ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = ln.Close() }()
		go func() {
			for {
				c, acceptErr := ln.Accept()
				if acceptErr != nil {
					return
				}
				go func(conn net.Conn) {
					defer func() { _ = conn.Close() }()
					var buf [64]byte
					n, readErr := conn.Read(buf[:])
					if readErr != nil || n == 0 {
						return
					}
					if bytes.HasPrefix(buf[:n], []byte("HEAD / HTTP/1.0")) {
						_, _ = io.WriteString(conn, "HTTP/1.0 200 OK\r\n\r\n")
					} else {
						// Non-TLS, non-"HTTP/" 5+ byte error banner triggers RecordHeaderError
						// and exercises the fresh TCP HTTP HEAD verification path.
						_, _ = io.WriteString(conn, "ERROR bad request\r\n")
					}
				}(c)
			}
		}()

		res := verify.ProbeTLS(ctx, ln.Addr().String(), false, 2*time.Second)
		if res.Error == "" || !res.TCPConnected || !res.CleartextObserved {
			t.Fatalf("expected TCPConnected=true, CleartextObserved=true, Error!=empty, got %+v", res)
		}
	})

	t.Run("untrusted_self_signed_tls_cert_is_not_cleartext", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		res := verify.ProbeTLS(ctx, srv.Listener.Addr().String(), false, 2*time.Second)
		if res.Error == "" {
			t.Fatalf("expected cert verification error when insecureSkipVerify=false, got %+v", res)
		}
		if !res.TCPConnected {
			t.Fatalf("expected TCPConnected=true for TLS cert verification failure, got %+v", res)
		}
		if res.CleartextObserved {
			t.Fatalf("expected CleartextObserved=false for TLS cert verification failure, got %+v", res)
		}
	})

	t.Run("tls_alert_is_not_cleartext", func(t *testing.T) {
		ln := startLoopbackTLSServer(t, &tls.Config{
			MinVersion: tls.VersionTLS13,
			GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
				return nil, errors.New("intentional handshake rejection")
			},
		})

		res := verify.ProbeTLS(ctx, ln.Addr().String(), true, 2*time.Second)
		if res.Error == "" {
			t.Fatalf("expected TLS alert error, got %+v", res)
		}
		if !res.TCPConnected {
			t.Fatalf("expected TCPConnected=true for TLS alert, got %+v", res)
		}
		if res.CleartextObserved {
			t.Fatalf("expected CleartextObserved=false for TLS alert, got %+v", res)
		}
	})

	t.Run("non_http_plaintext_banner_is_not_cleartext", func(t *testing.T) {
		ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = ln.Close() }()
		go func() {
			for {
				c, acceptErr := ln.Accept()
				if acceptErr != nil {
					return
				}
				go func(conn net.Conn) {
					defer func() { _ = conn.Close() }()
					_, _ = io.WriteString(conn, "SSH-2.0-OpenSSH_9.9\r\n")
				}(c)
			}
		}()

		res := verify.ProbeTLS(ctx, ln.Addr().String(), false, 2*time.Second)
		if res.Error == "" || !res.TCPConnected || res.CleartextObserved {
			t.Fatalf("expected TCPConnected=true, CleartextObserved=false for SSH banner, got %+v", res)
		}
	})

	t.Run("immediate_eof_is_not_cleartext", func(t *testing.T) {
		ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = ln.Close() }()
		go func() {
			for {
				c, acceptErr := ln.Accept()
				if acceptErr != nil {
					return
				}
				_ = c.Close()
			}
		}()

		res := verify.ProbeTLS(ctx, ln.Addr().String(), false, 2*time.Second)
		if res.Error == "" || !res.TCPConnected || res.CleartextObserved {
			t.Fatalf("expected TCPConnected=true, CleartextObserved=false for EOF server, got %+v", res)
		}
	})

	t.Run("handshake_timeout_is_not_cleartext", func(t *testing.T) {
		ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan struct{})
		defer func() {
			close(done)
			_ = ln.Close()
		}()
		go func() {
			for {
				c, acceptErr := ln.Accept()
				if acceptErr != nil {
					return
				}
				go func(conn net.Conn) {
					defer func() { _ = conn.Close() }()
					<-done
				}(c)
			}
		}()

		res := verify.ProbeTLS(ctx, ln.Addr().String(), false, 150*time.Millisecond)
		if res.Error == "" || !res.TCPConnected || res.CleartextObserved {
			t.Fatalf("expected TCPConnected=true, CleartextObserved=false for timeout server, got %+v", res)
		}
	})

	t.Run("successful_tls_sets_tcp_connected", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		res := verify.ProbeTLS(ctx, srv.Listener.Addr().String(), true, 2*time.Second)
		if res.Error != "" || !res.TCPConnected || res.CleartextObserved {
			t.Fatalf("expected TCPConnected=true, CleartextObserved=false, Error==empty, got %+v", res)
		}
	})

	t.Run("closed_port_sets_tcp_connected_false", func(t *testing.T) {
		ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr := ln.Addr().String()
		_ = ln.Close()

		res := verify.ProbeTLS(ctx, addr, false, 1*time.Second)
		if res.Error == "" || res.TCPConnected || res.CleartextObserved {
			t.Fatalf("expected TCPConnected=false, CleartextObserved=false for closed port, got %+v", res)
		}
	})
}

func TestRenderSSHDConfigAndSSHConfig(t *testing.T) {
	if verify.ErrSSHDUnavailable == nil || verify.ErrSSHDUnavailable.Error() != "sshd executable not found" {
		t.Fatalf("unexpected ErrSSHDUnavailable sentinel: %v", verify.ErrSSHDUnavailable)
	}

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "sshd_config")
	cfgBody := strings.Join([]string{
		"HostKey /nonexistent/unreadable_host_ed25519_key",
		"KexAlgorithms mlkem768x25519-sha256,curve25519-sha256",
		"PermitRootLogin no",
		"Match User deploy",
		"  PermitRootLogin forced-commands-only",
	}, "\n") + "\n"
	if err := os.WriteFile(cfgPath, []byte(cfgBody), 0o600); err != nil {
		t.Fatalf("write temp sshd_config: %v", err)
	}

	rawDefault, ver, err := verify.RenderSSHDConfig(t.Context(), cfgPath, "   ")
	if errors.Is(err, verify.ErrSSHDUnavailable) {
		t.Skipf("sshd unavailable on host: %v", err)
	}
	if err != nil {
		t.Fatalf("RenderSSHDConfig default matchCtx failed: %v", err)
	}
	if !strings.Contains(ver, "OpenSSH_") {
		t.Fatalf("expected OpenSSH_ version from sshd -V stderr, got %q", ver)
	}
	if strings.Contains(rawDefault, "Unable to load host key") {
		t.Fatalf("expected stderr hostkey warnings excluded from rendered stdout, got:\n%s", rawDefault)
	}
	if !strings.Contains(strings.ToLower(rawDefault), "\npermitrootlogin no\n") &&
		!strings.HasPrefix(strings.ToLower(rawDefault), "permitrootlogin no\n") {
		t.Fatalf("expected default matchCtx (user=latis) to evaluate PermitRootLogin no, got:\n%s", rawDefault)
	}

	rawDeploy, verDeploy, err := verify.RenderSSHDConfig(t.Context(), cfgPath, "user=deploy,host=localhost,addr=127.0.0.1")
	if err != nil {
		t.Fatalf("RenderSSHDConfig deploy matchCtx failed: %v", err)
	}
	if verDeploy != ver {
		t.Fatalf("expected stable sshd version %q, got %q", ver, verDeploy)
	}
	if !strings.Contains(strings.ToLower(rawDeploy), "permitrootlogin forced-commands-only") {
		t.Fatalf("expected deploy matchCtx to evaluate Match User deploy override, got:\n%s", rawDeploy)
	}

	sshRes := verify.SSHConfig(t.Context(), cfgPath)
	if sshRes.Error != "" {
		t.Fatalf("SSHConfig unexpected error: %s", sshRes.Error)
	}
	if sshRes.File != cfgPath || !sshRes.PQCKEXActive || len(sshRes.EffectiveKEX) != 2 {
		t.Fatalf("unexpected SSHConfigResult: %+v", sshRes)
	}

	brokenPath := filepath.Join(dir, "broken_sshd_config")
	if err := os.WriteFile(brokenPath, []byte("NotARealSSHDDirective invalid\n"), 0o600); err != nil {
		t.Fatalf("write broken sshd_config: %v", err)
	}
	if _, _, badErr := verify.RenderSSHDConfig(t.Context(), brokenPath, ""); badErr == nil || !strings.Contains(badErr.Error(), "sshd -T failed:") {
		t.Fatalf("expected sshd -T failure error wrapping combined output, got %v", badErr)
	}
	badRes := verify.SSHConfig(t.Context(), brokenPath)
	if !strings.Contains(badRes.Error, "sshd -T failed:") {
		t.Fatalf("expected SSHConfig error on broken config, got %+v", badRes)
	}
}

func TestSSRFGuardBlocksIMDSUnconditionallyAndLoopbackPrivateWhenEnabled(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	t.Run("imds_and_disallowed_ip_helpers", func(t *testing.T) {
		for _, host := range []string{
			"metadata.google.internal",
			"metadata.goog",
			"sub.metadata.google.internal.",
			"169.254.169.254",
			"instance-data.ec2.internal",
			"metadata.azure.internal",
			"[fd00:ec2::254]",
		} {
			if !verify.IsBlockedIMDSHostname(host) {
				t.Errorf("IsBlockedIMDSHostname(%q) = false, want true", host)
			}
		}
		if verify.IsBlockedIMDSHostname("api.example.com") {
			t.Errorf("IsBlockedIMDSHostname(api.example.com) = true, want false")
		}

		// Always blocked even with zero-value SSRFPolicy.
		for _, ipStr := range []string{
			"169.254.169.254",
			"169.254.0.1",
			"fe80::1",
			"fd00:ec2::254",
			"fd00:ec2::253",
			"100.100.100.200",
			"0.0.0.0",
			"0.1.2.3",
			"::",
			"::127.0.0.1",
			"::ffff:169.254.169.254",
			"224.0.0.1",
			"ff02::1",
			"64:ff9b::169.254.169.254",
			"64:ff9b::100.100.100.200",
			"64:ff9b:1::a9fe:a9fe",
			"64:ff9b:1::1",
			"2001::1",
		} {
			ip := net.ParseIP(ipStr)
			if !verify.IsDisallowedSSRFIP(ip, verify.SSRFPolicy{}) {
				t.Errorf("IsDisallowedSSRFIP(%s, zero) = false, want true", ipStr)
			}
		}

		// Loopback allowed by default, blocked when BlockLoopback=true.
		for _, loopStr := range []string{"127.0.0.1", "::1"} {
			ip := net.ParseIP(loopStr)
			if verify.IsDisallowedSSRFIP(ip, verify.SSRFPolicy{}) {
				t.Errorf("IsDisallowedSSRFIP(%s, zero) = true, want false", loopStr)
			}
			if !verify.IsDisallowedSSRFIP(ip, verify.SSRFPolicy{BlockLoopback: true}) {
				t.Errorf("IsDisallowedSSRFIP(%s, BlockLoopback) = false, want true", loopStr)
			}
		}

		// Private RFC1918/ULA, CGNAT/Tailscale (except 100.100.100.200 IMDS), and
		// DNS64/NAT64 public translations allowed when BlockPrivate=false, blocked when BlockPrivate=true.
		for _, privStr := range []string{
			"10.0.0.1",
			"172.16.0.1",
			"192.168.1.1",
			"fc00::1",
			"100.64.1.2",
			"64:ff9b::1.2.3.4",
		} {
			ip := net.ParseIP(privStr)
			if verify.IsDisallowedSSRFIP(ip, verify.SSRFPolicy{}) {
				t.Errorf("IsDisallowedSSRFIP(%s, zero) = true, want false", privStr)
			}
			if !verify.IsDisallowedSSRFIP(ip, verify.SSRFPolicy{BlockPrivate: true}) {
				t.Errorf("IsDisallowedSSRFIP(%s, BlockPrivate) = false, want true", privStr)
			}
		}
	})

	t.Run("unconditional_imds_blocking_on_probe_tls", func(t *testing.T) {
		for _, target := range []string{
			"169.254.169.254:80",
			"metadata.google.internal:443",
			"metadata.goog:443",
			"[fe80::1]:443",
			"[fd00:ec2::254]:443",
			"100.100.100.200:443",
			"0.0.0.0:443",
			"224.0.0.1:443",
		} {
			res := verify.ProbeTLSWithOptions(ctx, target, verify.ProbeTLSOptions{
				Timeout:                500 * time.Millisecond,
				CheckCleartextFallback: true,
			})
			if res.TCPConnected || res.ProbeIncomplete {
				t.Fatalf("ProbeTLSWithOptions(%q) expected no TCP connection and ProbeIncomplete=false, got %+v", target, res)
			}
			if !strings.Contains(res.Error, "refusing connection") {
				t.Fatalf("ProbeTLSWithOptions(%q) expected SSRF refusal error, got %+v", target, res)
			}
		}
	})

	t.Run("external_ssrf_policy_blocks_loopback_tls_and_cleartext_http_without_dialing", func(t *testing.T) {
		var tlsHits atomic.Int32
		tlsLn, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tlsLn.Close() }()
		go func() {
			for {
				c, acceptErr := tlsLn.Accept()
				if acceptErr != nil {
					return
				}
				tlsHits.Add(1)
				_ = c.Close()
			}
		}()

		var httpHits atomic.Int32
		httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			httpHits.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		defer httpSrv.Close()

		extPolicy := verify.SSRFPolicy{BlockLoopback: true, BlockPrivate: true}
		for _, addr := range []string{
			tlsLn.Addr().String(),
			httpSrv.Listener.Addr().String(),
			"localhost:443",
			"[::1]:443",
			"10.0.0.1:443",
			"172.16.0.1:443",
			"192.168.1.1:443",
			"[fc00::1]:443",
			"100.64.1.2:443",
			"[64:ff9b::1.2.3.4]:443",
			"[64:ff9b:1::1]:443",
		} {
			res := verify.ProbeTLSWithOptions(ctx, addr, verify.ProbeTLSOptions{
				InsecureSkipVerify:     true,
				Timeout:                500 * time.Millisecond,
				CheckCleartextFallback: true,
				SSRFPolicy:             extPolicy,
			})
			if res.TCPConnected || res.CleartextObserved {
				t.Fatalf("ProbeTLSWithOptions(%q, external SSRF) unexpectedly connected: %+v", addr, res)
			}
			if !strings.Contains(res.Error, "refusing connection") {
				t.Fatalf("ProbeTLSWithOptions(%q, external SSRF) expected refusal error, got %+v", addr, res)
			}
		}
		if tlsHits.Load() != 0 || httpHits.Load() != 0 {
			t.Fatalf("expected 0 connections to loopback listeners under BlockLoopback, got tls=%d http=%d", tlsHits.Load(), httpHits.Load())
		}
	})

	t.Run("dial_guarded_shared_deadline_and_cancel", func(t *testing.T) {
		canceledCtx, cancel := context.WithCancel(ctx)
		cancel()
		if conn, err := verify.DialGuarded(canceledCtx, &net.Dialer{Timeout: 250 * time.Millisecond}, "tcp", "localhost:1", verify.SSRFPolicy{}); err == nil {
			_ = conn.Close()
			t.Fatal("expected DialGuarded to fail immediately on canceled context")
		}

		// Successful loopback dial through DialGuarded with positive timeout still returns usable connection after defer cancel().
		ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = ln.Close() }()
		go func() {
			c, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			_, _ = io.WriteString(c, "pong")
			_ = c.Close()
		}()
		conn, err := verify.DialGuarded(ctx, &net.Dialer{Timeout: time.Second}, "tcp", ln.Addr().String(), verify.SSRFPolicy{})
		if err != nil {
			t.Fatalf("DialGuarded loopback failed: %v", err)
		}
		defer func() { _ = conn.Close() }()
		got, err := io.ReadAll(conn)
		if err != nil || string(got) != "pong" {
			t.Fatalf("expected connection to remain open after DialGuarded returns, got %q err=%v", string(got), err)
		}
	})
}
