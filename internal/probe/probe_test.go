package probe_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/output"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/probe"
	"github.com/mattpjohnston/latis/internal/rollup"
	"github.com/mattpjohnston/latis/internal/scanner"
)

func TestParseTargetAndLoadTargetsFile(t *testing.T) {
	t.Parallel()
	cases := []struct {
		in       string
		wantKind probe.TargetKind
		wantAddr string
		wantErr  bool
	}{
		{in: "example.com", wantKind: probe.TargetTLS, wantAddr: "example.com:443"},
		{in: "tls://api.example.com:8443", wantKind: probe.TargetTLS, wantAddr: "api.example.com:8443"},
		{in: "ssh://bastion.example.com", wantKind: probe.TargetSSH, wantAddr: "bastion.example.com:22"},
		{in: "ssh://127.0.0.1:2222", wantKind: probe.TargetSSH, wantAddr: "127.0.0.1:2222"},
		{in: "tls://[::1]:8443", wantKind: probe.TargetTLS, wantAddr: "[::1]:8443"},
		{in: "http://bad.example.com", wantErr: true},
		{in: "   ", wantErr: true},
	}
	for _, tc := range cases {
		got, err := probe.ParseTarget(tc.in)
		if tc.wantErr {
			if err == nil {
				t.Fatalf("ParseTarget(%q): expected error, got %+v", tc.in, got)
			}
			continue
		}
		if err != nil {
			t.Fatalf("ParseTarget(%q): unexpected error: %v", tc.in, err)
		}
		if got.Kind != tc.wantKind || got.Addr != tc.wantAddr {
			t.Fatalf("ParseTarget(%q) = %+v, want %s://%s", tc.in, got, tc.wantKind, tc.wantAddr)
		}
	}

	dir := t.TempDir()
	invPath := filepath.Join(dir, "targets.txt")
	content := "# Live estate targets\n\nedge.example.com # default TLS 443\nssh://bastion.example.com:2222\n"
	if err := os.WriteFile(invPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	targets, err := probe.LoadTargetsFile(invPath)
	if err != nil {
		t.Fatalf("LoadTargetsFile: %v", err)
	}
	if len(targets) != 2 || targets[0].String() != "tls://edge.example.com:443" || targets[1].String() != "ssh://bastion.example.com:2222" {
		t.Fatalf("unexpected parsed targets: %+v", targets)
	}
}

func TestLiveEstateProbeTLSAndSSHIntoUnifiedRollup(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	p384Cert := generateTestCert(t, elliptic.P384(), "pqc-edge.local")
	p256Cert := generateTestCert(t, elliptic.P256(), "legacy-edge.local")

	tlsPQCLn := startLoopbackTLS(t, ctx, p384Cert, []tls.CurveID{tls.X25519MLKEM768})
	tlsClassicLn := startLoopbackTLS(t, ctx, p256Cert, []tls.CurveID{tls.X25519}) // latis-exempt: classical loopback test fixture
	sshPQCLn := startLoopbackSSH(t, ctx, "SSH-2.0-OpenSSH_10.6", []string{"mlkem768x25519-sha256"}, []string{"ssh-mldsa44-ed25519"})
	sshClassicLn := startLoopbackSSH(t, ctx, "SSH-2.0-OpenSSH_8.9", []string{"curve25519-sha256", "diffie-hellman-group14-sha256"}, []string{"ssh-rsa", "rsa-sha2-256"})

	targets := []probe.Target{
		{Kind: probe.TargetTLS, Addr: tlsPQCLn.Addr().String()},
		{Kind: probe.TargetTLS, Addr: tlsClassicLn.Addr().String()},
		{Kind: probe.TargetSSH, Addr: sshPQCLn.Addr().String()},
		{Kind: probe.TargetSSH, Addr: sshClassicLn.Addr().String()},
	}

	pol, err := policy.Default("")
	if err != nil {
		t.Fatal(err)
	}

	rep, err := probe.Run(ctx, targets, probe.Options{
		Name:               "prod-edge-live",
		InsecureSkipVerify: true,
		Timeout:            3 * time.Second,
		Concurrency:        4,
	}, pol)
	if err != nil {
		t.Fatalf("probe.Run: %v", err)
	}

	if rep.TargetsProbed != 4 || rep.Reachable != 4 || rep.Unreachable != 0 {
		t.Fatalf("unexpected reachability counts: %+v", rep)
	}
	if rep.Scan.CertsInspected != 2 {
		t.Fatalf("expected 2 live certificates inspected, got %d", rep.Scan.CertsInspected)
	}
	if len(rep.TLSProbes) != 2 || !rep.TLSProbes[0].PQCKEXActive || rep.TLSProbes[1].PQCKEXActive {
		t.Fatalf("unexpected TLS probe results: %+v", rep.TLSProbes)
	}
	if len(rep.SSHProbes) != 2 || !rep.SSHProbes[0].PQCKEXActive || !rep.SSHProbes[0].PQCHostKeyActive || rep.SSHProbes[1].PQCKEXActive {
		t.Fatalf("unexpected SSH probe results: %+v", rep.SSHProbes)
	}

	gotRules := map[model.RuleID]int{}
	for _, f := range rep.Scan.ActiveFindings {
		if f.File == "tls://"+tlsPQCLn.Addr().String() || f.File == "ssh://"+sshPQCLn.Addr().String() {
			t.Fatalf("unexpected finding on PQC loopback endpoint: %+v", f)
		}
		gotRules[f.RuleID]++
	}
	for _, want := range []model.RuleID{policy.RuleTLSKEX, policy.RuleCertWeak, policy.RuleSSHKEX, policy.RuleSSHAuth} {
		if gotRules[want] == 0 {
			t.Fatalf("expected live probe finding for %s, got %v", want, gotRules)
		}
	}

	tmpDir := t.TempDir()
	liveCBOMBytes, err := output.RenderCBOM(rep.Scan, "0.1.0-test")
	if err != nil {
		t.Fatalf("RenderCBOM(live): %v", err)
	}
	liveCBOMPath := filepath.Join(tmpDir, "live-estate.cdx.json")
	if writeErr := os.WriteFile(liveCBOMPath, liveCBOMBytes, 0o600); writeErr != nil {
		t.Fatal(writeErr)
	}

	sarifBytes, err := output.RenderSARIF(rep.Scan.ActiveFindings, "0.1.0-test")
	if err != nil {
		t.Fatalf("RenderSARIF(live): %v", err)
	}
	if !strings.Contains(string(sarifBytes), "LATIS-SSH-001") || !strings.Contains(string(sarifBytes), "LATIS-TLS-002") {
		t.Fatalf("expected live SARIF output to include TLS and SSH rules")
	}

	repoDir := filepath.Join(tmpDir, "source-repo")
	if mkdirErr := os.MkdirAll(filepath.Join(repoDir, "nginx"), 0o750); mkdirErr != nil {
		t.Fatal(mkdirErr)
	}
	if writeErr := os.WriteFile(filepath.Join(repoDir, "nginx", "nginx.conf"), []byte("ssl_protocols TLSv1.3;\nssl_ecdh_curve X25519MLKEM768;\n"), 0o600); writeErr != nil {
		t.Fatal(writeErr)
	}
	repoScan, err := scanner.ScanRepo(ctx, repoDir, pol)
	if err != nil {
		t.Fatal(err)
	}
	repoCBOMBytes, err := output.RenderCBOM(repoScan, "0.1.0-test")
	if err != nil {
		t.Fatal(err)
	}
	repoCBOMPath := filepath.Join(tmpDir, "source-repo.cdx.json")
	if writeErr := os.WriteFile(repoCBOMPath, repoCBOMBytes, 0o600); writeErr != nil {
		t.Fatal(writeErr)
	}

	estate, err := rollup.AggregateFiles([]string{repoCBOMPath, liveCBOMPath})
	if err != nil {
		t.Fatalf("rollup.AggregateFiles(repo + live): %v", err)
	}
	if estate.TotalRepos != 2 {
		t.Fatalf("expected 2 estate entries (source repo + live estate), got %d", estate.TotalRepos)
	}
	if estate.PQCReady == 0 || estate.QuantumVulnerable == 0 {
		t.Fatalf("expected unified rollup to record both PQC-ready and quantum-vulnerable assets, got %+v", estate)
	}
}

func TestLiveProbeInspectsFullCertChainWeakIntermediate(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	chainCert := generateP384LeafWithRSA2048Intermediate(t)

	ln := startLoopbackTLSWithMinVersion(t, ctx, chainCert, tls.VersionTLS13, []tls.CurveID{tls.X25519MLKEM768})
	pol, err := policy.Default(string(policy.ProfileNSAHybrid2026))
	if err != nil {
		t.Fatal(err)
	}

	rep, err := probe.Run(ctx, []probe.Target{{Kind: probe.TargetTLS, Addr: ln.Addr().String()}}, probe.Options{
		Name:               "chain-test",
		InsecureSkipVerify: true,
		Timeout:            3 * time.Second,
		Concurrency:        1,
	}, pol)
	if err != nil {
		t.Fatalf("probe.Run: %v", err)
	}

	if rep.Scan.CertsInspected != 2 {
		t.Fatalf("expected 2 certs inspected (leaf + intermediate), got %d", rep.Scan.CertsInspected)
	}

	fileRef := "tls://" + ln.Addr().String()
	wantBomRefs := map[string]bool{
		"cert:" + fileRef + ":0": false,
		"cert:" + fileRef + ":1": false,
	}
	for _, a := range rep.Scan.Assets {
		if _, ok := wantBomRefs[a.BomRef]; ok && a.AssetType == "certificate" {
			wantBomRefs[a.BomRef] = true
		}
	}
	for ref, seen := range wantBomRefs {
		if !seen {
			t.Fatalf("missing expected certificate asset %s in %+v", ref, rep.Scan.Assets)
		}
	}

	var certFindings []model.Finding
	for _, f := range rep.Scan.ActiveFindings {
		if f.RuleID == policy.RuleCertWeak {
			certFindings = append(certFindings, f)
		}
	}
	if len(certFindings) != 1 {
		t.Fatalf("expected exactly 1 LATIS-CERT-001 finding for weak RSA-2048 intermediate, got %d: %+v", len(certFindings), certFindings)
	}
	if !strings.Contains(certFindings[0].Message, "intermediate #1") || !strings.Contains(certFindings[0].Message, "weak-intermediate.local") {
		t.Fatalf("expected finding message to identify intermediate #1 and subject, got: %s", certFindings[0].Message)
	}
	if certFindings[0].Severity != model.SeverityError {
		t.Fatalf("expected SeverityError for weak intermediate cert, got %s", certFindings[0].Severity)
	}
}

func TestLiveProbeTLS12DowngradeSeverityByPolicy(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	p384Cert := generateTestCert(t, elliptic.P384(), "downgrade-edge.local")

	downgradeLn := startLoopbackTLSWithMinVersion(t, ctx, p384Cert, tls.VersionTLS12, []tls.CurveID{tls.X25519MLKEM768, tls.X25519}) // latis-exempt: intentional TLS 1.2 downgrade test fixture
	strictLn := startLoopbackTLSWithMinVersion(t, ctx, p384Cert, tls.VersionTLS13, []tls.CurveID{tls.X25519MLKEM768, tls.X25519})

	hybridPol, err := policy.Default(string(policy.ProfileNSAHybrid2026))
	if err != nil {
		t.Fatal(err)
	}
	cnsaPol, err := policy.Default(string(policy.ProfileCNSA20))
	if err != nil {
		t.Fatal(err)
	}

	hybridRep, err := probe.Run(ctx, []probe.Target{
		{Kind: probe.TargetTLS, Addr: downgradeLn.Addr().String()},
		{Kind: probe.TargetTLS, Addr: strictLn.Addr().String()},
	}, probe.Options{InsecureSkipVerify: true, Timeout: 3 * time.Second, Concurrency: 2}, hybridPol)
	if err != nil {
		t.Fatalf("probe.Run (hybrid): %v", err)
	}

	downgradeFile := "tls://" + downgradeLn.Addr().String()
	strictFile := "tls://" + strictLn.Addr().String()
	wantFP := policy.Fingerprint(policy.RuleTLSVersion, downgradeFile, "live-tls12-downgrade")

	foundHybridDowngrade := false
	for _, f := range hybridRep.Scan.ActiveFindings {
		if f.File == strictFile && f.RuleID == policy.RuleTLSVersion {
			t.Fatalf("unexpected TLS version finding on TLS 1.3-only endpoint: %+v", f)
		}
		if f.File == downgradeFile && f.RuleID == policy.RuleTLSVersion && f.Fingerprint == wantFP {
			foundHybridDowngrade = true
			if f.Severity != model.SeverityWarning {
				t.Fatalf("expected SeverityWarning under nsa-hybrid-2026, got %s", f.Severity)
			}
		}
	}
	if !foundHybridDowngrade {
		t.Fatalf("expected live-tls12-downgrade finding under nsa-hybrid-2026, got %+v", hybridRep.Scan.ActiveFindings)
	}

	cnsaRep, err := probe.Run(ctx, []probe.Target{
		{Kind: probe.TargetTLS, Addr: downgradeLn.Addr().String()},
		{Kind: probe.TargetTLS, Addr: strictLn.Addr().String()},
	}, probe.Options{InsecureSkipVerify: true, Timeout: 3 * time.Second, Concurrency: 2}, cnsaPol)
	if err != nil {
		t.Fatalf("probe.Run (cnsa-2.0): %v", err)
	}

	foundCNSADowngrade := false
	for _, f := range cnsaRep.Scan.ActiveFindings {
		if f.File == strictFile && f.RuleID == policy.RuleTLSVersion {
			t.Fatalf("unexpected TLS version finding on TLS 1.3-only endpoint under cnsa-2.0: %+v", f)
		}
		if f.File == downgradeFile && f.RuleID == policy.RuleTLSVersion && f.Fingerprint == wantFP {
			foundCNSADowngrade = true
			if f.Severity != model.SeverityError {
				t.Fatalf("expected SeverityError under cnsa-2.0, got %s", f.Severity)
			}
		}
	}
	if !foundCNSADowngrade {
		t.Fatalf("expected live-tls12-downgrade finding under cnsa-2.0, got %+v", cnsaRep.Scan.ActiveFindings)
	}
}

func startLoopbackTLS(t *testing.T, ctx context.Context, cert tls.Certificate, curves []tls.CurveID) net.Listener {
	t.Helper()
	return startLoopbackTLSWithMinVersion(t, ctx, cert, tls.VersionTLS13, curves)
}

func startLoopbackTLSWithMinVersion(t *testing.T, ctx context.Context, cert tls.Certificate, minVer uint16, curves []tls.CurveID) net.Listener {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates:     []tls.Certificate{cert},
		MinVersion:       minVer,
		CurvePreferences: curves,
	})
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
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

func generateP384LeafWithRSA2048Intermediate(t *testing.T) tls.Certificate {
	t.Helper()
	caKey, err := rsa.GenerateKey(rand.Reader, 2048) // latis-exempt: intentional weak RSA-2048 intermediate test fixture
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(10),
		Subject:               pkix.Name{CommonName: "weak-intermediate.local"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create intermediate: %v", err)
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(11),
		Subject:      pkix.Name{CommonName: "p384-leaf.local"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caTmpl, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create leaf: %v", err)
	}
	return tls.Certificate{
		Certificate: [][]byte{leafDER, caDER},
		PrivateKey:  leafKey,
	}
}

func startLoopbackSSH(t *testing.T, ctx context.Context, banner string, kex []string, hostKeys []string) net.Listener {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	pkt := buildKexInitPacket(kex, hostKeys)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				_, _ = io.WriteString(conn, "Welcome notice before banner\r\n"+banner+"\r\n")
				_, _ = bufio.NewReader(conn).ReadString('\n')
				_, _ = conn.Write(pkt)
			}(c)
		}
	}()
	return ln
}

func buildKexInitPacket(kex []string, hostKeys []string) []byte {
	var payload bytes.Buffer
	payload.WriteByte(20)
	payload.Write(make([]byte, 16))
	writeSSHNameList(&payload, kex)
	writeSSHNameList(&payload, hostKeys)
	for range 8 {
		writeSSHNameList(&payload, nil)
	}
	payload.WriteByte(0)
	_ = binary.Write(&payload, binary.BigEndian, uint32(0))

	padLen := 8 - ((payload.Len() + 5) % 8)
	if padLen < 4 {
		padLen += 8
	}
	pktLen := uint32(1 + payload.Len() + padLen)

	var frame bytes.Buffer
	_ = binary.Write(&frame, binary.BigEndian, pktLen)
	frame.WriteByte(byte(padLen))
	frame.Write(payload.Bytes())
	frame.Write(make([]byte, padLen))
	return frame.Bytes()
}

func writeSSHNameList(w *bytes.Buffer, items []string) {
	joined := strings.Join(items, ",")
	_ = binary.Write(w, binary.BigEndian, uint32(len(joined)))
	w.WriteString(joined)
}

func generateTestCert(t *testing.T, curve elliptic.Curve, cn string) tls.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}
}

func TestProbeOpenSSH104ObsoleteMLDSAFailsClosed(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	ln := startLoopbackSSH(t, ctx, "SSH-2.0-OpenSSH_10.4p1", []string{"mlkem768x25519-sha256"}, []string{"ssh-mldsa44-ed25519@openssh.com"})

	pol, err := policy.Default(string(policy.ProfileNSAHybrid2026))
	if err != nil {
		t.Fatal(err)
	}

	rep, err := probe.Run(ctx, []probe.Target{{Kind: probe.TargetSSH, Addr: ln.Addr().String()}}, probe.Options{
		Name:    "openssh-104-obsolete",
		Timeout: 3 * time.Second,
	}, pol)
	if err != nil {
		t.Fatalf("probe.Run: %v", err)
	}

	if len(rep.SSHProbes) != 1 || rep.SSHProbes[0].PQCHostKeyActive {
		t.Fatalf("expected PQCHostKeyActive=false for obsolete @openssh.com host key, got %+v", rep.SSHProbes)
	}
	if len(rep.Scan.ActiveFindings) != 1 {
		t.Fatalf("expected 1 finding for obsolete @openssh.com host key, got %+v", rep.Scan.ActiveFindings)
	}
	f := rep.Scan.ActiveFindings[0]
	if f.RuleID != policy.RuleSSHAuth || f.Severity != model.SeverityError || f.Posture != model.PostureQuantumVulnerable {
		t.Fatalf("unexpected finding for obsolete @openssh.com host key: %+v", f)
	}
	for _, a := range rep.Scan.Assets {
		if strings.Contains(a.Name, "@openssh.com") && a.Posture == model.PosturePQCReady {
			t.Fatalf("obsolete @openssh.com host key asset must not be pqc-ready: %+v", a)
		}
	}
}

func TestProbeOpenSSH104ObsoleteMLDSACertFailsClosed(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	ln := startLoopbackSSH(t, ctx, "SSH-2.0-OpenSSH_10.4p1", []string{"mlkem768x25519-sha256"}, []string{"ssh-mldsa44-ed25519-cert-v01@openssh.com"})

	pol, err := policy.Default(string(policy.ProfileNSAHybrid2026))
	if err != nil {
		t.Fatal(err)
	}

	rep, err := probe.Run(ctx, []probe.Target{{Kind: probe.TargetSSH, Addr: ln.Addr().String()}}, probe.Options{
		Name:    "openssh-104-obsolete-cert",
		Timeout: 3 * time.Second,
	}, pol)
	if err != nil {
		t.Fatalf("probe.Run: %v", err)
	}

	if len(rep.SSHProbes) != 1 || rep.SSHProbes[0].PQCHostKeyActive {
		t.Fatalf("expected PQCHostKeyActive=false for obsolete -cert-v01@openssh.com host key, got %+v", rep.SSHProbes)
	}
	if len(rep.Scan.ActiveFindings) != 1 {
		t.Fatalf("expected 1 finding for obsolete -cert-v01@openssh.com host key, got %+v", rep.Scan.ActiveFindings)
	}
	f := rep.Scan.ActiveFindings[0]
	if f.RuleID != policy.RuleSSHAuth || f.Severity != model.SeverityError || f.Posture != model.PostureQuantumVulnerable {
		t.Fatalf("unexpected finding for obsolete -cert-v01@openssh.com host key: %+v", f)
	}
	for _, a := range rep.Scan.Assets {
		if strings.Contains(a.Name, "@openssh.com") && a.Posture == model.PosturePQCReady {
			t.Fatalf("obsolete -cert-v01@openssh.com host key asset must not be pqc-ready: %+v", a)
		}
	}
}
