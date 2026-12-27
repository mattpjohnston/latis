package verify

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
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
	TCPConnected            bool          `json:"tcp_connected,omitempty"`
	DialedRemoteAddr        string        `json:"dialed_remote_addr,omitempty"`
	CleartextObserved       bool          `json:"cleartext_observed,omitempty"`
	ProbeIncomplete         bool          `json:"probe_incomplete,omitempty"`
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

// ProbeTLSOptions configures native Go TLS wire probing behavior.
type ProbeTLSOptions struct {
	InsecureSkipVerify bool
	Timeout            time.Duration
	// CheckCleartextFallback enables bounded HTTP cleartext detection after a TLS
	// handshake failure. Defaults to false so PQC-only probes preserve wire behavior.
	CheckCleartextFallback bool
	// SSRFPolicy optionally tightens DNS-resolved dial restrictions (e.g. blocking
	// loopback, RFC 1918/ULA private IPs, CGNAT, and well-known NAT64 (64:ff9b::/96)
	// for external/MCP probes). Cloud IMDS (including 100.100.100.200 and NAT64-embedded
	// IMDS), link-local, multicast, unspecified, 64:ff9b:1::/48, and reserved SSRF
	// prefixes are always blocked regardless of zero-value SSRFPolicy.
	SSRFPolicy SSRFPolicy
}

// ProbeTLS performs a native Go TLS 1.3 handshake against host:port using hybrid ML-KEM,
// captures the full peer certificate chain, and runs classical-only and TLS 1.2 downgrade
// probes to determine ground-truth fallback posture on the wire.
func ProbeTLS(ctx context.Context, target string, insecureSkipVerify bool, timeout time.Duration) TLSProbeResult {
	return ProbeTLSWithOptions(ctx, target, ProbeTLSOptions{
		InsecureSkipVerify:     insecureSkipVerify,
		Timeout:                timeout,
		CheckCleartextFallback: true,
	})
}

// ProbeTLSWithOptions performs a native Go TLS 1.3 handshake against host:port using opts.
// Cleartext HTTP fallback verification runs only when opts.CheckCleartextFallback is true.
func ProbeTLSWithOptions(ctx context.Context, target string, opts ProbeTLSOptions) TLSProbeResult {
	if ctx == nil {
		ctx = context.Background()
	}
	var host string
	target, host = normalizeTLSTarget(target)
	if target == "" {
		return TLSProbeResult{
			Error: "empty TLS probe target",
		}
	}

	pqcCfg := &tls.Config{
		ServerName:         host,
		InsecureSkipVerify: opts.InsecureSkipVerify, //nolint:gosec // probe mode for internal or self-signed staging endpoints
		MinVersion:         tls.VersionTLS12,        // latis-exempt: probe must connect to legacy TLS 1.2 endpoints to diagnose them
		CurvePreferences: []tls.CurveID{
			tls.X25519MLKEM768,
			tls.SecP384r1MLKEM1024,
			tls.X25519,
			tls.CurveP256,
		},
	}

	dialCtx := ctx
	var cancel context.CancelFunc
	if opts.Timeout > 0 {
		dialCtx, cancel = context.WithTimeout(ctx, opts.Timeout)
		defer cancel()
	}
	// Compare ctx.Deadline() against dialCtx's actual deadline captured before dialing
	// so TCP dial latency cannot skew hsDeadlineFromParent into false-positive ProbeIncomplete.
	hsDeadlineFromParent := false
	if ctxDeadline, ok := ctx.Deadline(); ok {
		if dialDeadline, hasDialDeadline := dialCtx.Deadline(); hasDialDeadline && !ctxDeadline.After(dialDeadline) {
			hsDeadlineFromParent = true
		}
	}

	// Pass the parent ctx to net.Dialer so per-target SYN timeouts surface as net i/o timeouts
	// rather than context.DeadlineExceeded while still honoring parent context cancellation/deadlines.
	dialDeadlineFromParent := deadlineFromParentCtx(ctx, opts.Timeout)
	tcpConn, err := DialGuarded(ctx, &net.Dialer{Timeout: opts.Timeout}, "tcp", target, opts.SSRFPolicy)
	if err != nil {
		interrupted, _ := parentCtxInterrupted(ctx, err, dialDeadlineFromParent)
		return TLSProbeResult{
			Target:          target,
			ProbeIncomplete: interrupted,
			Error:           err.Error(),
		}
	}
	remoteAddr := ""
	if ra := tcpConn.RemoteAddr(); ra != nil {
		remoteAddr = ra.String()
	}
	fc := newFlightCountingConn(tcpConn)
	conn := tls.Client(fc, pqcCfg)
	if hsErr := conn.HandshakeContext(dialCtx); hsErr != nil {
		_ = conn.Close()
		flight := fc.StopAndSnapshot()
		probeIncomplete, _ := parentCtxInterrupted(ctx, hsErr, hsDeadlineFromParent)
		cleartext := false
		if opts.CheckCleartextFallback {
			cleartextDialAddr := target
			if remoteAddr != "" {
				cleartextDialAddr = remoteAddr
			}
			var cleartextInterrupted bool
			cleartext, cleartextInterrupted = detectCleartextAfterTLSFailure(ctx, cleartextDialAddr, host, opts.Timeout, opts.SSRFPolicy, hsErr, flight.ServerFlightBytes)
			if cleartextInterrupted && !cleartext {
				probeIncomplete = true
			}
		}
		return TLSProbeResult{
			Target:            target,
			TCPConnected:      true,
			DialedRemoteAddr:  remoteAddr,
			CleartextObserved: cleartext,
			ProbeIncomplete:   probeIncomplete,
			Error:             hsErr.Error(),
		}
	}
	flight := fc.StopAndSnapshot()
	st := conn.ConnectionState()
	_ = conn.Close()

	pol, _ := policy.Default("")
	flightRisk, _ := pol.EvaluateTLSFlightBytes(flight.ServerFlightBytes)

	res := TLSProbeResult{
		Target:                  target,
		TCPConnected:            true,
		DialedRemoteAddr:        remoteAddr,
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

	secondaryAddr := target
	if remoteAddr != "" {
		secondaryAddr = remoteAddr
	}

	classicDeadlineFromParent := deadlineFromParentCtx(ctx, opts.Timeout)
	classicCfg := &tls.Config{
		ServerName:         host,
		InsecureSkipVerify: opts.InsecureSkipVerify,                  //nolint:gosec // probe mode for internal or self-signed staging endpoints
		MinVersion:         tls.VersionTLS12,                         // latis-exempt: probe must connect to legacy TLS 1.2 endpoints to diagnose them
		CurvePreferences:   []tls.CurveID{tls.X25519, tls.CurveP256}, // latis-exempt: intentional classical-only fallback probe
	}
	if c2, err2 := dialGuardedTLS(ctx, secondaryAddr, opts.Timeout, opts.SSRFPolicy, classicCfg); err2 == nil {
		res.ClassicalFallback = true
		_ = c2.Close()
	} else if interrupted, errMsg := parentCtxInterrupted(ctx, err2, classicDeadlineFromParent); interrupted {
		res.ProbeIncomplete = true
		res.Error = errMsg
		return res
	}

	tls12DeadlineFromParent := deadlineFromParentCtx(ctx, opts.Timeout)
	tls12Cfg := &tls.Config{
		ServerName:         host,
		InsecureSkipVerify: opts.InsecureSkipVerify, //nolint:gosec // probe mode for internal or self-signed staging endpoints
		MinVersion:         tls.VersionTLS12,        // latis-exempt: intentional TLS 1.2 downgrade probe
		MaxVersion:         tls.VersionTLS12,        // latis-exempt: intentional TLS 1.2 downgrade probe
	}
	if c3, err3 := dialGuardedTLS(ctx, secondaryAddr, opts.Timeout, opts.SSRFPolicy, tls12Cfg); err3 == nil {
		if c3.ConnectionState().Version == tls.VersionTLS12 {
			res.TLS12DowngradeAllowed = true
		}
		_ = c3.Close()
	} else if interrupted, errMsg := parentCtxInterrupted(ctx, err3, tls12DeadlineFromParent); interrupted {
		res.ProbeIncomplete = true
		res.Error = errMsg
		return res
	}

	return res
}

func dialGuardedTLS(ctx context.Context, dialAddr string, timeout time.Duration, ssrfPolicy SSRFPolicy, cfg *tls.Config) (*tls.Conn, error) {
	hsCtx := ctx
	var cancel context.CancelFunc
	if timeout > 0 {
		hsCtx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	tcpConn, err := DialGuarded(ctx, &net.Dialer{Timeout: timeout}, "tcp", dialAddr, ssrfPolicy)
	if err != nil {
		return nil, err
	}
	tlsConn := tls.Client(tcpConn, cfg)
	if hsErr := tlsConn.HandshakeContext(hsCtx); hsErr != nil {
		_ = tlsConn.Close()
		return nil, hsErr
	}
	return tlsConn, nil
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

// ErrSSHDUnavailable indicates that no sshd executable was found on the host.
var ErrSSHDUnavailable = errors.New("sshd executable not found")

// DefaultSSHDMatchContext is the canonical OpenSSH -C connection specification used
// when rendering effective sshd -T output without an explicit caller Match context.
const DefaultSSHDMatchContext = "user=latis,host=localhost,addr=127.0.0.1"

// RenderSSHDConfig runs rootless `sshd -T -f <cfgFile> -h <ephemeral-key> -C <matchCtx>`
// and returns pure stdout effective configuration lines alongside a best-effort `sshd -V`
// version string. Empty or whitespace matchCtx defaults to DefaultSSHDMatchContext.
func RenderSSHDConfig(ctx context.Context, cfgFile, matchCtx string) (rawOutput string, sshdVersion string, err error) {
	if ctx == nil {
		ctx = context.Background()
	}
	matchSpec := strings.TrimSpace(matchCtx)
	if matchSpec == "" {
		matchSpec = DefaultSSHDMatchContext
	}
	sshdBin, err := findSSHD()
	if err != nil {
		return "", "", fmt.Errorf("%w: %w", ErrSSHDUnavailable, err)
	}

	sshdVersion = probeSSHDVersion(ctx, sshdBin)

	tmpDir, err := os.MkdirTemp("", "latis-sshd-*")
	if err != nil {
		return "", sshdVersion, err
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	keyPath := filepath.Join(tmpDir, "host_ed25519")
	if keyErr := writeTempEd25519OpenSSHKey(ctx, keyPath); keyErr != nil {
		return "", sshdVersion, keyErr
	}

	sshdCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(sshdCtx, sshdBin, "-T", "-f", cfgFile, "-h", keyPath, "-C", matchSpec)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		combined := strings.TrimSpace(stderr.String())
		if outTrim := strings.TrimSpace(stdout.String()); outTrim != "" {
			if combined != "" {
				combined += "\n" + outTrim
			} else {
				combined = outTrim
			}
		}
		return "", sshdVersion, fmt.Errorf("sshd -T failed: %w (%s)", err, combined)
	}
	return stripInjectedEphemeralHostKey(stdout.String(), keyPath), sshdVersion, nil
}

// stripInjectedEphemeralHostKey removes only the synthetic `hostkey <keyPath>`
// line produced by the temporary `-h <keyPath>` flag injected for rootless
// `sshd -T` execution, preserving all user-configured HostKey directives.
func stripInjectedEphemeralHostKey(raw, ephemeralKeyPath string) string {
	if ephemeralKeyPath == "" || !strings.Contains(raw, ephemeralKeyPath) {
		return raw
	}
	hasTrailingNewline := strings.HasSuffix(raw, "\n")
	lines := strings.Split(strings.TrimSuffix(raw, "\n"), "\n")
	out := make([]string, 0, len(lines))
	for _, line := range lines {
		trimmed := strings.TrimSpace(strings.TrimSuffix(line, "\r"))
		if sep := strings.IndexAny(trimmed, " \t"); sep > 0 {
			dir := strings.TrimSpace(trimmed[:sep])
			val := strings.TrimSpace(trimmed[sep+1:])
			if strings.EqualFold(dir, "hostkey") && val == ephemeralKeyPath {
				continue
			}
		}
		out = append(out, line)
	}
	joined := strings.Join(out, "\n")
	if hasTrailingNewline && joined != "" {
		return joined + "\n"
	}
	return joined
}

func probeSSHDVersion(ctx context.Context, sshdBin string) string {
	verCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	// OpenSSH prints `sshd -V` version details to stderr.
	out, _ := exec.CommandContext(verCtx, sshdBin, "-V").CombinedOutput()
	firstNonEmpty := ""
	for _, rawLine := range strings.Split(string(out), "\n") {
		line := strings.TrimSpace(strings.ReplaceAll(rawLine, "\r", ""))
		if line == "" {
			continue
		}
		if firstNonEmpty == "" {
			firstNonEmpty = line
		}
		if strings.Contains(line, "OpenSSH_") {
			return line
		}
	}
	return firstNonEmpty
}

// SSHConfig runs rootless `sshd -T -f <file> -h <ephemeral-key>` to validate effective KEX.
func SSHConfig(ctx context.Context, cfgFile string) SSHConfigResult {
	out, _, err := RenderSSHDConfig(ctx, cfgFile, "")
	if err != nil {
		return SSHConfigResult{File: cfgFile, Error: err.Error()}
	}
	res := SSHConfigResult{File: cfgFile}
	foundKEX := false
	for _, line := range strings.Split(out, "\n") {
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

func isParentContextError(ctx context.Context, err error) bool {
	if ctx == nil || ctx.Err() == nil || err == nil {
		return false
	}
	return errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled)
}

func deadlineFromParentCtx(ctx context.Context, timeout time.Duration) bool {
	if ctx == nil {
		return false
	}
	ctxDeadline, ok := ctx.Deadline()
	if !ok {
		return false
	}
	return timeout <= 0 || !ctxDeadline.After(time.Now().Add(timeout))
}

func parentCtxInterrupted(ctx context.Context, err error, fromParentDeadline bool) (bool, string) {
	if err == nil {
		return false, ""
	}
	if isParentContextError(ctx, err) {
		return true, ctx.Err().Error()
	}
	if fromParentDeadline && (isNetTimeoutError(err) || errors.Is(err, context.DeadlineExceeded)) {
		if ctx != nil && ctx.Err() != nil {
			return true, ctx.Err().Error()
		}
		return true, context.DeadlineExceeded.Error()
	}
	if ctx != nil && ctx.Err() != nil && isNetTimeoutError(err) {
		return true, ctx.Err().Error()
	}
	return false, ""
}

func detectCleartextAfterTLSFailure(ctx context.Context, target, host string, timeout time.Duration, ssrfPolicy SSRFPolicy, hsErr error, serverBytes int) (cleartext bool, ctxInterrupted bool) {
	var recErr tls.RecordHeaderError
	if errors.As(hsErr, &recErr) {
		if hasCleartextHTTPPrefix(recErr.RecordHeader[:]) {
			return true, false
		}
		return probeCleartextHTTP(ctx, target, host, timeout, ssrfPolicy)
	}

	// If the peer already sent bytes and crypto/tls did not report a RecordHeaderError,
	// it spoke valid TLS record framing (e.g. TLS alert or certificate verification failure).
	if serverBytes > 0 {
		return false, false
	}

	// Some plaintext HTTP servers (including Go net/http) block waiting for '\n' on a
	// binary TLS ClientHello that happens to contain no 0x0a byte, causing HandshakeContext
	// to time out or receive EOF without a RecordHeaderError. Other plaintext HTTP servers
	// reject the binary ClientHello after reading an initial chunk and close without draining
	// unread socket bytes, producing a TCP RST (*net.OpError such as ECONNRESET/EPIPE/ECONNABORTED)
	// with zero server flight bytes. Positively verify with a short bounded HTTP HEAD request;
	// only an explicit "HTTP/" response counts as cleartext.
	var opErr *net.OpError
	if errors.Is(hsErr, context.DeadlineExceeded) || errors.Is(hsErr, context.Canceled) || errors.Is(hsErr, io.EOF) || errors.Is(hsErr, io.ErrUnexpectedEOF) || isNetTimeoutError(hsErr) || errors.As(hsErr, &opErr) {
		if ctx.Err() != nil {
			return false, true
		}
		return probeCleartextHTTP(ctx, target, host, timeout, ssrfPolicy)
	}
	return false, false
}

func normalizeTLSTarget(raw string) (string, string) {
	target := strings.TrimSpace(raw)
	if target == "" {
		return "", ""
	}
	if host, port, err := net.SplitHostPort(target); err == nil {
		if strings.TrimSpace(host) == "" {
			return "", ""
		}
		if port == "" {
			return net.JoinHostPort(host, "443"), host
		}
		return target, host
	}
	bare := target
	if strings.HasPrefix(bare, "[") && strings.HasSuffix(bare, "]") {
		bare = bare[1 : len(bare)-1]
		if strings.TrimSpace(bare) == "" {
			return "", ""
		}
	}
	if addr, err := netip.ParseAddr(bare); err == nil {
		normHost := addr.String()
		return net.JoinHostPort(normHost, "443"), normHost
	}
	if !strings.Contains(target, ":") {
		return net.JoinHostPort(target, "443"), target
	}
	return target, ""
}

func probeCleartextHTTP(ctx context.Context, target, host string, timeout time.Duration, ssrfPolicy SSRFPolicy) (cleartext bool, ctxInterrupted bool) {
	if ctx.Err() != nil {
		return false, true
	}
	probeTimeout := shortCleartextProbeTimeout(timeout)

	// Pass the parent ctx directly to net.Dialer (with Timeout: probeTimeout) so per-target
	// dial timeouts surface as net i/o timeouts while parent ctx cancellation/deadlines
	// surface directly as context errors.
	dialDeadlineFromParent := deadlineFromParentCtx(ctx, probeTimeout)
	conn, err := DialGuarded(ctx, &net.Dialer{Timeout: probeTimeout}, "tcp", target, ssrfPolicy)
	if err != nil {
		interrupted, _ := parentCtxInterrupted(ctx, err, dialDeadlineFromParent)
		return false, interrupted
	}
	defer func() { _ = conn.Close() }()

	var closedByParentCtx atomic.Bool
	stopCancel := context.AfterFunc(ctx, func() {
		closedByParentCtx.Store(true)
		_ = conn.Close()
	})
	defer stopCancel()

	deadline := time.Now().Add(probeTimeout)
	deadlineFromParentCtx := false
	if ctxDeadline, ok := ctx.Deadline(); ok && !ctxDeadline.After(deadline) {
		deadline = ctxDeadline
		deadlineFromParentCtx = true
	}
	_ = conn.SetDeadline(deadline)

	req := fmt.Sprintf("HEAD / HTTP/1.0\r\nHost: %s\r\n\r\n", formatHTTPHostHeader(host))
	if _, writeErr := io.WriteString(conn, req); writeErr != nil {
		interrupted := closedByParentCtx.Load() || isParentContextError(ctx, writeErr) ||
			(isNetTimeoutError(writeErr) && (deadlineFromParentCtx || ctx.Err() != nil))
		return false, interrupted
	}

	var buf [64]byte
	n, err := io.ReadAtLeast(conn, buf[:], len("HTTP/"))
	if err != nil {
		interrupted := closedByParentCtx.Load() || isParentContextError(ctx, err) ||
			(isNetTimeoutError(err) && (deadlineFromParentCtx || ctx.Err() != nil))
		return false, interrupted
	}
	if n < len("HTTP/") {
		return false, false
	}
	return hasCleartextHTTPPrefix(buf[:n]), false
}

func hasCleartextHTTPPrefix(b []byte) bool {
	return bytes.HasPrefix(b, []byte("HTTP/"))
}

func shortCleartextProbeTimeout(timeout time.Duration) time.Duration {
	const maxProbe = 500 * time.Millisecond
	if timeout <= 0 || timeout > maxProbe {
		return maxProbe
	}
	return timeout
}

func formatHTTPHostHeader(host string) string {
	h := strings.TrimSpace(host)
	h = strings.NewReplacer("\r", "", "\n", "").Replace(h)
	if h == "" {
		return "localhost"
	}
	if strings.Contains(h, ":") && !strings.HasPrefix(h, "[") {
		return "[" + h + "]"
	}
	return h
}

func isNetTimeoutError(err error) bool {
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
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
