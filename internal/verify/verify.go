package verify

import (
	"context"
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

	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/scanner"
)

// CertSummary summarizes one X.509 certificate in a live TLS peer chain.
type CertSummary struct {
	Position int      `json:"position"` // 0 = leaf, 1+ = intermediate/root
	Subject  string   `json:"subject"`
	Issuer   string   `json:"issuer"`
	KeyAlgo  string   `json:"key_algo,omitempty"`
	SigAlgo  string   `json:"sig_algo,omitempty"`
	IsMLDSA  bool     `json:"is_mldsa,omitempty"`
	IsSLHDSA bool     `json:"is_slhdsa,omitempty"`
	IsMTC    bool     `json:"is_mtc,omitempty"`
	MTCOIDs  []string `json:"mtc_oids,omitempty"`
}

// TLSProbeResult captures ground-truth wire-level TLS handshake negotiation.
type TLSProbeResult struct {
	Target                  string        `json:"target"`
	TLSVersion              string        `json:"tls_version"`
	CipherSuite             string        `json:"cipher_suite"`
	NegotiatedGroup         string        `json:"negotiated_group"`
	NegotiatedGroupID       uint16        `json:"negotiated_group_id"`
	PQCKEXActive            bool          `json:"pqc_kex_active"`
	PQAuthAlgo              string        `json:"pq_auth_algo,omitempty"`
	MTCActive               bool          `json:"mtc_active,omitempty"`
	ClassicalFallback       bool          `json:"classical_fallback_allowed"`
	TLS12DowngradeAllowed   bool          `json:"tls12_downgrade_allowed"`
	ClientFlightBytes       int           `json:"client_flight_bytes,omitempty"`
	ServerFlightBytes       int           `json:"server_flight_bytes,omitempty"`
	TotalHandshakeBytes     int           `json:"total_handshake_bytes,omitempty"`
	CertChainBytes          int           `json:"cert_chain_bytes,omitempty"`
	ServerFlightRecords     int           `json:"server_flight_records,omitempty"`
	ServerFlightSegmentsEst int           `json:"server_flight_segments_est,omitempty"`
	FlightMTURisk           string        `json:"flight_mtu_risk,omitempty"`
	ServerExtensions        []string      `json:"server_extensions,omitempty"`
	PeerCertAlgo            string        `json:"peer_cert_algo,omitempty"`
	PeerCertSubject         string        `json:"peer_cert_subject,omitempty"`
	PeerCertChain           []CertSummary `json:"peer_cert_chain,omitempty"`
	PeerCertDER             []byte        `json:"-"`
	PeerCertChainDER        [][]byte      `json:"-"`
	Error                   string        `json:"error,omitempty"`
}

// SSHConfigResult captures offline rootless sshd -T effective config verification.
type SSHConfigResult struct {
	File             string   `json:"file"`
	EffectiveKEX     []string `json:"effective_kex"`
	EffectiveHostKey []string `json:"effective_host_key,omitempty"`
	EffectivePubkey  []string `json:"effective_pubkey,omitempty"`
	PQCKEXActive     bool     `json:"pqc_kex_active"`
	Error            string   `json:"error,omitempty"`
}

// Report summarizes live wire and offline config verification checks.
type Report struct {
	ElapsedMS       float64           `json:"elapsed_ms"`
	TLSProbes       []TLSProbeResult  `json:"tls_probes,omitempty"`
	SSHChecks       []SSHConfigResult `json:"ssh_checks,omitempty"`
	LoopbackPQC     *TLSProbeResult   `json:"loopback_pqc,omitempty"`
	LoopbackClassic *TLSProbeResult   `json:"loopback_classical_downgrade,omitempty"`
}

// ProbeTLS performs a native Go TLS 1.3 handshake against host:port using hybrid ML-KEM,
// captures the full peer certificate chain, and runs classical-only and TLS 1.2 downgrade
// probes to determine ground-truth fallback posture on the wire.
func ProbeTLS(ctx context.Context, target string, insecureSkipVerify bool, timeout time.Duration) TLSProbeResult {
	if !strings.Contains(target, ":") {
		target += ":443"
	}
	host, _, _ := net.SplitHostPort(target)

	pqcCfg := &tls.Config{
		ServerName:         host,
		InsecureSkipVerify: insecureSkipVerify, //nolint:gosec // probe mode for internal or self-signed staging endpoints
		MinVersion:         tls.VersionTLS12,   // latis-exempt: probe must connect to legacy TLS 1.2 endpoints to diagnose them
		CurvePreferences: []tls.CurveID{
			tls.X25519MLKEM768,
			tls.SecP384r1MLKEM1024,
			tls.X25519,
			tls.CurveP256,
		},
	}

	dialCtx := ctx
	var cancel context.CancelFunc
	if timeout > 0 {
		dialCtx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}

	tcpConn, err := (&net.Dialer{Timeout: timeout}).DialContext(dialCtx, "tcp", target)
	if err != nil {
		return TLSProbeResult{Target: target, Error: err.Error()}
	}
	fc := newFlightCountingConn(tcpConn)
	conn := tls.Client(fc, pqcCfg)
	if hsErr := conn.HandshakeContext(dialCtx); hsErr != nil {
		_ = conn.Close()
		return TLSProbeResult{Target: target, Error: hsErr.Error()}
	}
	flight := fc.StopAndSnapshot()
	st := conn.ConnectionState()
	_ = conn.Close()

	pol, _ := policy.Default("")
	flightRisk, _ := pol.EvaluateTLSFlightBytes(flight.ServerFlightBytes)

	res := TLSProbeResult{
		Target:                  target,
		TLSVersion:              tls.VersionName(st.Version),
		CipherSuite:             tls.CipherSuiteName(st.CipherSuite),
		NegotiatedGroup:         st.CurveID.String(),
		NegotiatedGroupID:       uint16(st.CurveID),
		PQCKEXActive:            isPQCCurveID(st.CurveID),
		ClientFlightBytes:       flight.ClientFlightBytes,
		ServerFlightBytes:       flight.ServerFlightBytes,
		TotalHandshakeBytes:     flight.TotalHandshakeBytes,
		ServerFlightRecords:     flight.ServerFlightRecords,
		ServerFlightSegmentsEst: estimateTCPMSSSegments(flight.ServerFlightBytes),
		FlightMTURisk:           flightRisk,
	}
	for _, extID := range flight.ServerExtensionIDs {
		res.ServerExtensions = append(res.ServerExtensions, FormatTLSExtensionID(extID))
		if extID == TLSExtTrustAnchors {
			res.MTCActive = true
		}
	}

	if len(st.PeerCertificates) > 0 {
		res.PeerCertChain = make([]CertSummary, 0, len(st.PeerCertificates))
		res.PeerCertChainDER = make([][]byte, 0, len(st.PeerCertificates))
		for idx, cert := range st.PeerCertificates {
			derCopy := append([]byte(nil), cert.Raw...)
			res.PeerCertChainDER = append(res.PeerCertChainDER, derCopy)
			res.CertChainBytes += len(derCopy)

			summary := CertSummary{
				Position: idx,
				Subject:  cert.Subject.String(),
				Issuer:   cert.Issuer.String(),
				SigAlgo:  cert.SignatureAlgorithm.String(),
			}
			if parsed, ok := scanner.InspectDERCertificate(derCopy, pol); ok {
				summary.KeyAlgo = parsed.KeyAlgo
				if parsed.SigAlgo != "" {
					summary.SigAlgo = parsed.SigAlgo
				}
				summary.IsMLDSA = parsed.IsMLDSA
				summary.IsSLHDSA = parsed.IsSLHDSA
				summary.IsMTC = parsed.IsMTC
				summary.MTCOIDs = parsed.MTCOIDs
				if parsed.IsMTC {
					res.MTCActive = true
				}
				if idx == 0 && (parsed.IsMLDSA || parsed.IsSLHDSA) {
					res.PQAuthAlgo = parsed.KeyAlgo
				}
			}
			res.PeerCertChain = append(res.PeerCertChain, summary)

			if idx == 0 {
				res.PeerCertSubject = summary.Subject
				res.PeerCertDER = derCopy
				res.PeerCertAlgo = summary.KeyAlgo
			}
		}
	}

	classicDialer := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: timeout},
		Config: &tls.Config{
			ServerName:         host,
			InsecureSkipVerify: insecureSkipVerify,                       //nolint:gosec // probe mode for internal or self-signed staging endpoints
			MinVersion:         tls.VersionTLS12,                         // latis-exempt: probe must connect to legacy TLS 1.2 endpoints to diagnose them
			CurvePreferences:   []tls.CurveID{tls.X25519, tls.CurveP256}, // latis-exempt: intentional classical-only fallback probe
		},
	}
	if c2, err2 := classicDialer.DialContext(ctx, "tcp", target); err2 == nil {
		res.ClassicalFallback = true
		_ = c2.Close()
	}

	tls12Dialer := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: timeout},
		Config: &tls.Config{
			ServerName:         host,
			InsecureSkipVerify: insecureSkipVerify, //nolint:gosec // probe mode for internal or self-signed staging endpoints
			MinVersion:         tls.VersionTLS12,   // latis-exempt: intentional TLS 1.2 downgrade probe
			MaxVersion:         tls.VersionTLS12,   // latis-exempt: intentional TLS 1.2 downgrade probe
		},
	}
	if c3, err3 := tls12Dialer.DialContext(ctx, "tcp", target); err3 == nil {
		if tc, ok := c3.(*tls.Conn); ok && tc.ConnectionState().Version == tls.VersionTLS12 {
			res.TLS12DowngradeAllowed = true
		}
		_ = c3.Close()
	}

	return res
}

// LoopbackSelfTest spins up ephemeral native Go TLS 1.3 listeners and proves both
// hybrid X25519MLKEM768 negotiation and classical-downgrade detection offline.
func LoopbackSelfTest(ctx context.Context) (TLSProbeResult, TLSProbeResult, error) {
	cert, err := generateEphemeralP384Cert()
	if err != nil {
		return TLSProbeResult{}, TLSProbeResult{}, err
	}

	pqcLn, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates:     []tls.Certificate{cert},
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
	})
	if err != nil {
		return TLSProbeResult{}, TLSProbeResult{}, err
	}
	defer func() { _ = pqcLn.Close() }()
	go serveLoopback(ctx, pqcLn, 3)

	pqcRes := ProbeTLS(ctx, pqcLn.Addr().String(), true, 3*time.Second)

	classicLn, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates:     []tls.Certificate{cert},
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519}, // latis-exempt: intentional classical downgrade loopback fixture
	})
	if err != nil {
		return pqcRes, TLSProbeResult{}, err
	}
	defer func() { _ = classicLn.Close() }()
	go serveLoopback(ctx, classicLn, 3)

	classicRes := ProbeTLS(ctx, classicLn.Addr().String(), true, 3*time.Second)
	return pqcRes, classicRes, nil
}

// SSHConfig runs rootless `sshd -T -f <file> -h <ephemeral-key>` to validate effective KEX.
func SSHConfig(ctx context.Context, cfgFile string) SSHConfigResult {
	sshdBin, err := findSSHD()
	if err != nil {
		return SSHConfigResult{File: cfgFile, Error: err.Error()}
	}
	tmpDir, err := os.MkdirTemp("", "latis-sshd-*")
	if err != nil {
		return SSHConfigResult{File: cfgFile, Error: err.Error()}
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	keyPath := filepath.Join(tmpDir, "host_ed25519")
	if keyErr := writeTempEd25519OpenSSHKey(ctx, keyPath); keyErr != nil {
		return SSHConfigResult{File: cfgFile, Error: keyErr.Error()}
	}

	sshdCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(sshdCtx, sshdBin, "-T", "-f", cfgFile, "-h", keyPath, "-C", "user=latis,host=localhost,addr=127.0.0.1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		return SSHConfigResult{File: cfgFile, Error: fmt.Sprintf("sshd -T failed: %v (%s)", err, strings.TrimSpace(string(out)))}
	}
	res := SSHConfigResult{File: cfgFile}
	foundKEX := false
	for _, line := range strings.Split(string(out), "\n") {
		lower := strings.ToLower(strings.TrimSpace(line))
		switch {
		case strings.HasPrefix(lower, "kexalgorithms "):
			val := strings.TrimSpace(line[len("kexalgorithms "):])
			res.EffectiveKEX = strings.Split(val, ",")
			foundKEX = true
			for _, k := range res.EffectiveKEX {
				if strings.Contains(strings.ToLower(k), "mlkem") {
					res.PQCKEXActive = true
				}
			}
		case strings.HasPrefix(lower, "hostkeyalgorithms "):
			val := strings.TrimSpace(line[len("hostkeyalgorithms "):])
			res.EffectiveHostKey = strings.Split(val, ",")
		case strings.HasPrefix(lower, "pubkeyacceptedalgorithms "):
			val := strings.TrimSpace(line[len("pubkeyacceptedalgorithms "):])
			res.EffectivePubkey = strings.Split(val, ",")
		}
	}
	if !foundKEX {
		return SSHConfigResult{File: cfgFile, Error: "kexalgorithms not found in sshd -T output"}
	}
	return res
}

func isPQCCurveID(id tls.CurveID) bool {
	return id == tls.X25519MLKEM768 || id == tls.SecP256r1MLKEM768 || id == tls.SecP384r1MLKEM1024 || id == tls.CurveID(514)
}

func serveLoopback(ctx context.Context, ln net.Listener, maxConns int) {
	for range maxConns {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		if tc, ok := c.(*tls.Conn); ok {
			_ = tc.HandshakeContext(ctx)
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

func writeTempEd25519OpenSSHKey(ctx context.Context, path string) error {
	if bin, err := exec.LookPath("ssh-keygen"); err == nil {
		cmd := exec.CommandContext(ctx, bin, "-q", "-t", "ed25519", "-N", "", "-f", path)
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
