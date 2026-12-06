package verify

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/latis-sh/latis/internal/policy"
	"github.com/latis-sh/latis/internal/scanner"
)

// TLSProbeResult captures ground-truth wire-level TLS handshake negotiation.
type TLSProbeResult struct {
	Target             string `json:"target"`
	TLSVersion         string `json:"tls_version"`
	CipherSuite        string `json:"cipher_suite"`
	NegotiatedGroup    string `json:"negotiated_group"`
	NegotiatedGroupID  uint16 `json:"negotiated_group_id"`
	PQCKEXActive       bool   `json:"pqc_kex_active"`
	ClassicalFallback  bool   `json:"classical_fallback_allowed"`
	PeerCertAlgo       string `json:"peer_cert_algo,omitempty"`
	PeerCertSubject    string `json:"peer_cert_subject,omitempty"`
	Error              string `json:"error,omitempty"`
}

// SSHConfigResult captures offline rootless sshd -T effective config verification.
type SSHConfigResult struct {
	File         string   `json:"file"`
	EffectiveKEX []string `json:"effective_kex"`
	PQCKEXActive bool     `json:"pqc_kex_active"`
	Error        string   `json:"error,omitempty"`
}

// VerifyReport summarizes live wire and config verification checks.
type VerifyReport struct {
	ElapsedMS       float64           `json:"elapsed_ms"`
	TLSProbes       []TLSProbeResult  `json:"tls_probes,omitempty"`
	SSHChecks       []SSHConfigResult `json:"ssh_checks,omitempty"`
	LoopbackPQC     *TLSProbeResult   `json:"loopback_pqc,omitempty"`
	LoopbackClassic *TLSProbeResult   `json:"loopback_classical_downgrade,omitempty"`
}

// ProbeTLS performs a real native Go TLS 1.3 handshake against host:port using hybrid ML-KEM
// and optionally runs a classical-only probe to check whether classical fallback is still open.
func ProbeTLS(target string, insecureSkipVerify bool, timeout time.Duration) TLSProbeResult {
	if !strings.Contains(target, ":") {
		target = target + ":443"
	}
	host, _, _ := net.SplitHostPort(target)
	dialer := &net.Dialer{Timeout: timeout}

	pqcCfg := &tls.Config{
		ServerName:         host,
		InsecureSkipVerify: insecureSkipVerify, //nolint:gosec // probe mode for internal/self-signed staging endpoints
		MinVersion:         tls.VersionTLS12,
		CurvePreferences: []tls.CurveID{
			tls.X25519MLKEM768,
			tls.SecP384r1MLKEM1024,
			tls.X25519,
			tls.CurveP256,
		},
	}

	conn, err := tls.DialWithDialer(dialer, "tcp", target, pqcCfg)
	if err != nil {
		return TLSProbeResult{Target: target, Error: err.Error()}
	}
	st := conn.ConnectionState()
	_ = conn.Close()

	res := TLSProbeResult{
		Target:            target,
		TLSVersion:        tls.VersionName(st.Version),
		CipherSuite:       tls.CipherSuiteName(st.CipherSuite),
		NegotiatedGroup:   st.CurveID.String(),
		NegotiatedGroupID: uint16(st.CurveID),
		PQCKEXActive:      isPQCCurveID(st.CurveID),
	}

	if len(st.PeerCertificates) > 0 {
		leaf := st.PeerCertificates[0]
		res.PeerCertSubject = leaf.Subject.String()
		pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw})
		cfg, _ := policy.DefaultConfig("")
		if parsed := scanner.InspectPEMCertificates(pemBytes, cfg); len(parsed) > 0 {
			res.PeerCertAlgo = parsed[0].KeyAlgo
		}
	}

	// Second probe: test whether the server accepts a classical-only handshake (fallback check).
	classicCfg := &tls.Config{
		ServerName:         host,
		InsecureSkipVerify: insecureSkipVerify, //nolint:gosec
		MinVersion:         tls.VersionTLS12,
		CurvePreferences:   []tls.CurveID{tls.X25519, tls.CurveP256},
	}
	c2, err2 := tls.DialWithDialer(dialer, "tcp", target, classicCfg)
	if err2 == nil {
		res.ClassicalFallback = true
		_ = c2.Close()
	}

	return res
}

// LoopbackSelfTest spins up an ephemeral native Go TLS 1.3 server with X25519MLKEM768 and proves
// both hybrid PQC negotiation and classical-downgrade detection with zero external binaries.
func LoopbackSelfTest() (TLSProbeResult, TLSProbeResult, error) {
	cert, err := generateEphemeralP384Cert()
	if err != nil {
		return TLSProbeResult{}, TLSProbeResult{}, err
	}

	// 1. PQC-only TLS 1.3 loopback server
	pqcLn, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates:     []tls.Certificate{cert},
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
	})
	if err != nil {
		return TLSProbeResult{}, TLSProbeResult{}, err
	}
	defer pqcLn.Close()
	go serveLoopback(pqcLn, 2)

	pqcRes := ProbeTLS(pqcLn.Addr().String(), true, 3*time.Second)

	// 2. Simulated classical-downgrade server (X25519 only)
	classicLn, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates:     []tls.Certificate{cert},
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519},
	})
	if err != nil {
		return pqcRes, TLSProbeResult{}, err
	}
	defer classicLn.Close()
	go serveLoopback(classicLn, 2)

	classicRes := ProbeTLS(classicLn.Addr().String(), true, 3*time.Second)
	return pqcRes, classicRes, nil
}

// VerifySSHConfig runs rootless `sshd -T -f <file> -h <ephemeral-key>` to validate effective KEX.
func VerifySSHConfig(cfgFile string) SSHConfigResult {
	sshdBin, err := findSSHD()
	if err != nil {
		return SSHConfigResult{File: cfgFile, Error: err.Error()}
	}
	tmpDir, err := os.MkdirTemp("", "latis-sshd-*")
	if err != nil {
		return SSHConfigResult{File: cfgFile, Error: err.Error()}
	}
	defer os.RemoveAll(tmpDir)

	keyPath := filepath.Join(tmpDir, "host_ed25519")
	if err := writeTempEd25519OpenSSHKey(keyPath); err != nil {
		return SSHConfigResult{File: cfgFile, Error: err.Error()}
	}

	cmd := exec.Command(sshdBin, "-T", "-f", cfgFile, "-h", keyPath)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return SSHConfigResult{File: cfgFile, Error: fmt.Sprintf("sshd -T failed: %v (%s)", err, strings.TrimSpace(string(out)))}
	}
	for _, line := range strings.Split(string(out), "\n") {
		if strings.HasPrefix(strings.ToLower(line), "kexalgorithms ") {
			val := strings.TrimSpace(line[len("kexalgorithms "):])
			kexList := strings.Split(val, ",")
			active := false
			for _, k := range kexList {
				if strings.Contains(strings.ToLower(k), "mlkem") {
					active = true
				}
			}
			return SSHConfigResult{
				File:         cfgFile,
				EffectiveKEX: kexList,
				PQCKEXActive: active,
			}
		}
	}
	return SSHConfigResult{File: cfgFile, Error: "kexalgorithms not found in sshd -T output"}
}

func isPQCCurveID(id tls.CurveID) bool {
	return id == tls.X25519MLKEM768 || id == tls.SecP256r1MLKEM768 || id == tls.SecP384r1MLKEM1024 || id == tls.CurveID(514)
}

func serveLoopback(ln net.Listener, maxConns int) {
	for range maxConns {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		if tc, ok := c.(*tls.Conn); ok {
			_ = tc.Handshake()
		}
		_ = c.Close()
	}
}

func generateEphemeralP384Cert() (tls.Certificate, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "latis-loopback.local"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}, nil
}

func findSSHD() (string, error) {
	for _, p := range []string{"/usr/sbin/sshd", "/sbin/sshd", "/opt/homebrew/sbin/sshd"} {
		if _, err := os.Stat(p); err == nil {
			return p, nil
		}
	}
	return exec.LookPath("sshd")
}

func writeTempEd25519OpenSSHKey(path string) error {
	// Prefer ssh-keygen if available so OpenSSH format matches local sshd exactly.
	if bin, err := exec.LookPath("ssh-keygen"); err == nil {
		cmd := exec.Command(bin, "-q", "-t", "ed25519", "-N", "", "-f", path)
		if err := cmd.Run(); err == nil {
			return nil
		}
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return err
	}
	b := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})
	return os.WriteFile(path, b, 0o600)
}
