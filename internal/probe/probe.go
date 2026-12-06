package probe

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/scanner"
	"github.com/mattpjohnston/latis/internal/verify"
)

// TargetKind identifies the transport protocol to probe on a live endpoint.
type TargetKind string

// Supported TargetKind values.
const (
	TargetTLS TargetKind = "tls"
	TargetSSH TargetKind = "ssh"
)

// Target represents a validated live network endpoint to probe.
type Target struct {
	Kind TargetKind `json:"kind"`
	Addr string     `json:"addr"`
}

// String formats Target in canonical scheme://host:port form.
func (t Target) String() string {
	return string(t.Kind) + "://" + t.Addr
}

// SSHProbeResult captures RFC 4253 SSH_MSG_KEXINIT wire negotiation offers.
type SSHProbeResult struct {
	Target            string   `json:"target"`
	Banner            string   `json:"banner,omitempty"`
	KEXAlgorithms     []string `json:"kex_algorithms,omitempty"`
	HostKeyAlgorithms []string `json:"host_key_algorithms,omitempty"`
	PQCKEXActive      bool     `json:"pqc_kex_active"`
	PQCHostKeyActive  bool     `json:"pqc_host_key_active"`
	Error             string   `json:"error,omitempty"`
}

// Options configures live estate probing behavior.
type Options struct {
	Name               string
	InsecureSkipVerify bool
	Timeout            time.Duration
	Concurrency        int
}

// Report bundles raw TLS/SSH wire probes with a canonical ScanResult for CBOM, SARIF, and rollup.
type Report struct {
	Scan          *model.ScanResult       `json:"scan"`
	TLSProbes     []verify.TLSProbeResult `json:"tls_probes"`
	SSHProbes     []SSHProbeResult        `json:"ssh_probes"`
	TargetsProbed int                     `json:"targets_probed"`
	Reachable     int                     `json:"reachable"`
	Unreachable   int                     `json:"unreachable"`
}

// ParseTarget validates and normalizes a live endpoint specification at the boundary.
// Supported forms: "tls://host[:port]", "ssh://host[:port]", or "host[:port]" (defaults to tls).
func ParseTarget(raw string) (Target, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return Target{}, errors.New("empty probe target")
	}

	kind := TargetTLS
	defaultPort := "443"
	addr := s

	if idx := strings.Index(s, "://"); idx != -1 {
		scheme := strings.ToLower(s[:idx])
		addr = s[idx+3:]
		switch TargetKind(scheme) {
		case TargetTLS:
			kind = TargetTLS
			defaultPort = "443"
		case TargetSSH:
			kind = TargetSSH
			defaultPort = "22"
		default:
			return Target{}, fmt.Errorf("unsupported probe scheme %q (valid: tls, ssh)", scheme)
		}
	}

	if slash := strings.IndexByte(addr, '/'); slash != -1 {
		addr = addr[:slash]
	}
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return Target{}, fmt.Errorf("missing host in probe target %q", raw)
	}

	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		host = strings.Trim(addr, "[]")
		port = defaultPort
	}
	if host == "" {
		return Target{}, fmt.Errorf("missing host in probe target %q", raw)
	}
	if port == "" {
		port = defaultPort
	}
	return Target{
		Kind: kind,
		Addr: net.JoinHostPort(host, port),
	}, nil
}

// LoadTargetsFile parses a newline-delimited inventory of live probe targets.
// Blank lines and lines starting with '#' are ignored.
func LoadTargetsFile(path string) ([]Target, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read targets file: %w", err)
	}
	var out []Target
	for idx, rawLine := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if hash := strings.IndexByte(line, '#'); hash != -1 {
			line = strings.TrimSpace(line[:hash])
		}
		t, err := ParseTarget(line)
		if err != nil {
			return nil, fmt.Errorf("%s:%d: %w", path, idx+1, err)
		}
		out = append(out, t)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%s: no probe targets found", path)
	}
	return out, nil
}

// SSH connects directly over TCP, exchanges RFC 4253 version banners, and parses
// the server's SSH_MSG_KEXINIT packet without shelling out to external ssh binaries.
func SSH(ctx context.Context, target string, timeout time.Duration) SSHProbeResult {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	if _, _, err := net.SplitHostPort(target); err != nil {
		target = net.JoinHostPort(strings.Trim(target, "[]"), "22")
	}

	dialer := &net.Dialer{Timeout: timeout}
	conn, err := dialer.DialContext(ctx, "tcp", target)
	if err != nil {
		return SSHProbeResult{Target: target, Error: err.Error()}
	}
	defer func() { _ = conn.Close() }()

	deadline := time.Now().Add(timeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	_ = conn.SetDeadline(deadline)

	reader := bufio.NewReaderSize(conn, 8192)
	banner, err := readSSHBanner(reader)
	if err != nil {
		return SSHProbeResult{Target: target, Error: err.Error()}
	}
	if _, writeErr := io.WriteString(conn, "SSH-2.0-LatisProbe\r\n"); writeErr != nil {
		return SSHProbeResult{Target: target, Banner: banner, Error: fmt.Sprintf("write client banner: %v", writeErr)}
	}

	kexAlgos, hostKeyAlgos, err := readSSHKexInit(reader)
	if err != nil {
		return SSHProbeResult{Target: target, Banner: banner, Error: err.Error()}
	}

	res := SSHProbeResult{
		Target:            target,
		Banner:            banner,
		KEXAlgorithms:     kexAlgos,
		HostKeyAlgorithms: hostKeyAlgos,
	}
	for _, k := range kexAlgos {
		if strings.Contains(strings.ToLower(k), "mlkem") {
			res.PQCKEXActive = true
			break
		}
	}
	for _, hk := range hostKeyAlgos {
		if strings.Contains(strings.ToLower(hk), "mldsa") {
			res.PQCHostKeyActive = true
			break
		}
	}
	return res
}

// Run executes concurrent live TLS and SSH probes and projects them into canonical
// Latis ScanResult assets and findings for CycloneDX 1.7 CBOM, SARIF, and rollup output.
func Run(ctx context.Context, targets []Target, opts Options, pol policy.Policy) (*Report, error) {
	if len(targets) == 0 {
		return nil, errors.New("at least one probe target is required")
	}
	if opts.Name == "" {
		opts.Name = "live-estate"
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 5 * time.Second
	}
	if opts.Concurrency <= 0 {
		opts.Concurrency = 8
	}
	if opts.Concurrency > len(targets) {
		opts.Concurrency = len(targets)
	}

	start := time.Now()
	type probeOutcome struct {
		target Target
		tlsRes *verify.TLSProbeResult
		sshRes *SSHProbeResult
	}
	outcomes := make([]probeOutcome, len(targets))

	jobs := make(chan int, len(targets))
	for i := range targets {
		jobs <- i
	}
	close(jobs)

	var wg sync.WaitGroup
	for range opts.Concurrency {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range jobs {
				t := targets[idx]
				switch t.Kind {
				case TargetTLS:
					r := verify.ProbeTLS(ctx, t.Addr, opts.InsecureSkipVerify, opts.Timeout)
					outcomes[idx] = probeOutcome{target: t, tlsRes: &r}
				case TargetSSH:
					r := SSH(ctx, t.Addr, opts.Timeout)
					outcomes[idx] = probeOutcome{target: t, sshRes: &r}
				}
			}
		}()
	}
	wg.Wait()

	scan := &model.ScanResult{
		Repo:           opts.Name,
		Policy:         string(pol.Profile),
		FilesScanned:   len(targets),
		ActiveFindings: []model.Finding{},
		Assets:         []model.Asset{},
	}
	rep := &Report{
		Scan:          scan,
		TLSProbes:     []verify.TLSProbeResult{},
		SSHProbes:     []SSHProbeResult{},
		TargetsProbed: len(targets),
	}

	for _, o := range outcomes {
		if o.tlsRes != nil {
			rep.TLSProbes = append(rep.TLSProbes, *o.tlsRes)
			if o.tlsRes.Error != "" {
				rep.Unreachable++
			} else {
				rep.Reachable++
			}
			evaluateTLSProbe(*o.tlsRes, pol, scan)
		}
		if o.sshRes != nil {
			rep.SSHProbes = append(rep.SSHProbes, *o.sshRes)
			if o.sshRes.Error != "" {
				rep.Unreachable++
			} else {
				rep.Reachable++
			}
			evaluateSSHProbe(*o.sshRes, pol, scan)
		}
	}

	scan.ElapsedMS = float64(time.Since(start).Microseconds()) / 1000.0
	return rep, nil
}

func evaluateTLSProbe(r verify.TLSProbeResult, pol policy.Policy, scan *model.ScanResult) {
	fileRef := "tls://" + r.Target
	if r.Error != "" {
		scan.ActiveFindings = append(scan.ActiveFindings, model.Finding{
			Fingerprint: policy.Fingerprint(policy.RuleTLSVersion, fileRef, "probe-error"),
			RuleID:      policy.RuleTLSVersion,
			File:        fileRef,
			Line:        1,
			Message:     fmt.Sprintf("Live TLS probe failed for %s: %s", r.Target, r.Error),
			Remediation: "Verify endpoint reachability, TLS listener health, and certificate trust (or pass --insecure for internal self-signed staging targets).",
			Severity:    model.SeverityError,
			Posture:     model.PostureQuantumVulnerable,
		})
		return
	}

	if r.TLSVersion == "TLS 1.3" {
		scan.Assets = append(scan.Assets, model.Asset{
			BomRef:    fmt.Sprintf("proto:%s:tls", fileRef),
			Name:      "TLS 1.3",
			AssetType: "protocol",
			File:      fileRef,
			Posture:   model.PosturePQCReady,
			Protocol:  &model.ProtocolDetails{Type: "tls", Version: "1.3"},
		})
	} else {
		scan.Assets = append(scan.Assets, model.Asset{
			BomRef:    fmt.Sprintf("proto:%s:tls", fileRef),
			Name:      r.TLSVersion,
			AssetType: "protocol",
			File:      fileRef,
			Posture:   model.PostureQuantumVulnerable,
			Protocol:  &model.ProtocolDetails{Type: "tls", Version: r.TLSVersion},
		})
		scan.ActiveFindings = append(scan.ActiveFindings, model.Finding{
			Fingerprint: policy.Fingerprint(policy.RuleTLSVersion, fileRef, "live-tls-ver:"+r.TLSVersion),
			RuleID:      policy.RuleTLSVersion,
			File:        fileRef,
			Line:        1,
			Message:     fmt.Sprintf("Live endpoint %s negotiated legacy %s (< TLS 1.3)", r.Target, r.TLSVersion),
			Remediation: "Enable TLS 1.3 with hybrid X25519MLKEM768 or SecP384r1MLKEM1024 key exchange on this listener.",
			Severity:    model.SeverityError,
			Posture:     model.PostureQuantumVulnerable,
		})
	}

	groupName := r.NegotiatedGroup
	if groupName == "" {
		groupName = fmt.Sprintf("group-%d", r.NegotiatedGroupID)
	}
	if r.PQCKEXActive {
		scan.Assets = append(scan.Assets, model.Asset{
			BomRef:           fmt.Sprintf("alg:%s:kex", fileRef),
			Name:             groupName,
			AssetType:        "algorithm",
			Primitive:        "kem",
			File:             fileRef,
			Posture:          model.PosturePQCReady,
			NISTQuantumLevel: 3,
		})
		if pol.Profile == policy.ProfileCNSA20 && r.ClassicalFallback {
			scan.ActiveFindings = append(scan.ActiveFindings, model.Finding{
				Fingerprint: policy.Fingerprint(policy.RuleTLSKEX, fileRef, "live-classical-fallback"),
				RuleID:      policy.RuleTLSKEX,
				File:        fileRef,
				Line:        1,
				Message:     fmt.Sprintf("Live endpoint %s accepts classical-only TLS KEX fallback under %s", r.Target, pol.Profile),
				Remediation: "Disable classical-only curve fallbacks once client fleet supports ML-KEM hybrid key exchange.",
				Severity:    model.SeverityWarning,
				Posture:     model.PostureStopgap,
			})
		}
	} else {
		scan.Assets = append(scan.Assets, model.Asset{
			BomRef:    fmt.Sprintf("alg:%s:kex", fileRef),
			Name:      groupName,
			AssetType: "algorithm",
			Primitive: "key-agree",
			File:      fileRef,
			Posture:   model.PostureQuantumVulnerable,
		})
		scan.ActiveFindings = append(scan.ActiveFindings, model.Finding{
			Fingerprint: policy.Fingerprint(policy.RuleTLSKEX, fileRef, "live-tls-kex:"+groupName),
			RuleID:      policy.RuleTLSKEX,
			File:        fileRef,
			Line:        1,
			Message:     fmt.Sprintf("Live endpoint %s negotiated classical-only TLS KEX group %s (no ML-KEM hybrid)", r.Target, groupName),
			Remediation: "Enable X25519MLKEM768 or SecP384r1MLKEM1024 on the TLS terminator (OpenSSL >= 3.5, Go >= 1.24, or AWS ELB PQ policy).",
			Severity:    model.SeverityError,
			Posture:     model.PostureQuantumVulnerable,
		})
	}

	if len(r.PeerCertDER) > 0 {
		pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: r.PeerCertDER})
		for i, c := range scanner.InspectPEMCertificates(pemBytes, pol) {
			scan.CertsInspected++
			scan.Assets = append(scan.Assets, model.Asset{
				BomRef:           fmt.Sprintf("cert:%s:%d", fileRef, i),
				Name:             fmt.Sprintf("%s (%s)", c.Subject, c.KeyAlgo),
				AssetType:        "certificate",
				OID:              c.KeyOID,
				File:             fileRef,
				Posture:          c.Posture,
				NISTQuantumLevel: c.NISTLevel,
				Cert: &model.CertDetails{
					Subject:   c.Subject,
					Issuer:    c.Issuer,
					NotBefore: c.NotBefore.UTC().Format(time.RFC3339),
					NotAfter:  c.NotAfter.UTC().Format(time.RFC3339),
					SigAlgRef: c.SigAlgo,
					PubKeyRef: c.KeyAlgo,
				},
			})
			if c.Vulnerability != "" {
				scan.ActiveFindings = append(scan.ActiveFindings, model.Finding{
					Fingerprint: policy.Fingerprint(policy.RuleCertWeak, fileRef, fmt.Sprintf("live-cert:%s:%s", c.Subject, c.KeyAlgo)),
					RuleID:      policy.RuleCertWeak,
					File:        fileRef,
					Line:        1,
					Message:     fmt.Sprintf("Live TLS certificate on %s ('%s') uses %s (sig=%s, expires=%s)", r.Target, c.Subject, c.Vulnerability, c.SigAlgo, c.NotAfter.UTC().Format("2006-01-02")),
					Remediation: "Issue ML-DSA certificates for private PKI/mTLS or ECDSA P-384 / RSA-3072 interim stopgap certificates for public WebPKI.",
					Severity:    model.SeverityError,
					Posture:     c.Posture,
				})
			}
		}
	}
}

func evaluateSSHProbe(r SSHProbeResult, pol policy.Policy, scan *model.ScanResult) {
	fileRef := "ssh://" + r.Target
	if r.Error != "" {
		scan.ActiveFindings = append(scan.ActiveFindings, model.Finding{
			Fingerprint: policy.Fingerprint(policy.RuleSSHKEX, fileRef, "probe-error"),
			RuleID:      policy.RuleSSHKEX,
			File:        fileRef,
			Line:        1,
			Message:     fmt.Sprintf("Live SSH probe failed for %s: %s", r.Target, r.Error),
			Remediation: "Verify SSH port reachability and banner/KEXINIT response.",
			Severity:    model.SeverityError,
			Posture:     model.PostureQuantumVulnerable,
		})
		return
	}

	kexJoined := strings.Join(r.KEXAlgorithms, ",")
	hasSntrup := false
	for _, k := range r.KEXAlgorithms {
		if strings.Contains(strings.ToLower(k), "sntrup761") {
			hasSntrup = true
			break
		}
	}

	if r.PQCKEXActive {
		scan.Assets = append(scan.Assets, model.Asset{
			BomRef:           fmt.Sprintf("alg:%s:kex", fileRef),
			Name:             kexJoined,
			AssetType:        "algorithm",
			Primitive:        "kem",
			File:             fileRef,
			Posture:          model.PosturePQCReady,
			NISTQuantumLevel: 3,
		})
		if hasSntrup && !pol.AllowSntrupFallback {
			scan.ActiveFindings = append(scan.ActiveFindings, model.Finding{
				Fingerprint: policy.Fingerprint(policy.RuleSSHKEX, fileRef, "live-ssh-sntrup"),
				RuleID:      policy.RuleSSHKEX,
				File:        fileRef,
				Line:        1,
				Message:     fmt.Sprintf("Live SSH endpoint %s offers non-NIST sntrup761 fallback under %s: %s", r.Target, pol.Profile, kexJoined),
				Remediation: "Remove `sntrup761x25519-sha512` once all peers run OpenSSH >= 9.9 (`mlkem768x25519-sha256`).",
				Severity:    model.SeverityWarning,
				Posture:     model.PostureStopgap,
			})
		}
	} else {
		scan.Assets = append(scan.Assets, model.Asset{
			BomRef:    fmt.Sprintf("alg:%s:kex", fileRef),
			Name:      kexJoined,
			AssetType: "algorithm",
			Primitive: "key-agree",
			File:      fileRef,
			Posture:   model.PostureQuantumVulnerable,
		})
		scan.ActiveFindings = append(scan.ActiveFindings, model.Finding{
			Fingerprint: policy.Fingerprint(policy.RuleSSHKEX, fileRef, "live-ssh-kex:"+kexJoined),
			RuleID:      policy.RuleSSHKEX,
			File:        fileRef,
			Line:        1,
			Message:     fmt.Sprintf("Live SSH endpoint %s offers classical-only KEX algorithms: %s", r.Target, kexJoined),
			Remediation: "Upgrade to OpenSSH >= 9.9 and set `KexAlgorithms mlkem768x25519-sha256`.",
			Severity:    model.SeverityError,
			Posture:     model.PostureQuantumVulnerable,
		})
	}

	if len(r.HostKeyAlgorithms) > 0 {
		hkJoined := strings.Join(r.HostKeyAlgorithms, ",")
		lower := strings.ToLower(hkJoined)
		hasWeak := strings.Contains(lower, "ssh-rsa") || strings.Contains(lower, "rsa-sha2-256") || strings.Contains(lower, "nistp256")
		hasEd25519Only := strings.Contains(lower, "ssh-ed25519") && !r.PQCHostKeyActive

		posture := model.PosturePQCReady
		level := 3
		if !r.PQCHostKeyActive {
			posture = model.PostureQuantumVulnerable
			level = 0
		}
		scan.Assets = append(scan.Assets, model.Asset{
			BomRef:           fmt.Sprintf("alg:%s:hostkey", fileRef),
			Name:             hkJoined,
			AssetType:        "algorithm",
			Primitive:        "signature",
			File:             fileRef,
			Posture:          posture,
			NISTQuantumLevel: level,
		})
		if hasWeak || (!pol.AllowBareEd25519HostKey && hasEd25519Only) {
			scan.ActiveFindings = append(scan.ActiveFindings, model.Finding{
				Fingerprint: policy.Fingerprint(policy.RuleSSHAuth, fileRef, "live-ssh-hostkey:"+hkJoined),
				RuleID:      policy.RuleSSHAuth,
				File:        fileRef,
				Line:        1,
				Message:     fmt.Sprintf("Live SSH endpoint %s advertises quantum-vulnerable host key algorithms: %s", r.Target, hkJoined),
				Remediation: "Migrate to OpenSSH 10.6+ composite ML-DSA host keys or `ecdsa-sha2-nistp384` interim stopgaps.",
				Severity:    model.SeverityWarning,
				Posture:     model.PostureQuantumVulnerable,
			})
		}
	}
}

func readSSHBanner(r *bufio.Reader) (string, error) {
	for range 32 {
		line, err := r.ReadString('\n')
		if err != nil {
			return "", fmt.Errorf("read SSH banner: %w", err)
		}
		if len(line) > 512 {
			return "", errors.New("SSH banner line exceeded 512 bytes")
		}
		trimmed := strings.TrimRight(line, "\r\n")
		if strings.HasPrefix(trimmed, "SSH-") {
			return trimmed, nil
		}
	}
	return "", errors.New("SSH server sent too many pre-banner lines")
}

func readSSHKexInit(r *bufio.Reader) ([]string, []string, error) {
	var lenBuf [4]byte
	if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
		return nil, nil, fmt.Errorf("read SSH packet length: %w", err)
	}
	pktLen := binary.BigEndian.Uint32(lenBuf[:])
	if pktLen < 2 || pktLen > 65536 {
		return nil, nil, fmt.Errorf("invalid SSH packet length %d", pktLen)
	}
	pkt := make([]byte, pktLen)
	if _, err := io.ReadFull(r, pkt); err != nil {
		return nil, nil, fmt.Errorf("read SSH packet payload: %w", err)
	}
	padLen := int(pkt[0])
	if 1+padLen >= len(pkt) {
		return nil, nil, fmt.Errorf("invalid SSH padding length %d for packet %d", padLen, pktLen)
	}
	payload := pkt[1 : len(pkt)-padLen]
	if len(payload) < 17 {
		return nil, nil, fmt.Errorf("truncated SSH KEXINIT payload (%d bytes)", len(payload))
	}
	if payload[0] != 20 {
		return nil, nil, fmt.Errorf("expected SSH_MSG_KEXINIT (20), got message type %d", payload[0])
	}

	kex, next, err := readSSHNameList(payload, 17)
	if err != nil {
		return nil, nil, fmt.Errorf("parse kex_algorithms: %w", err)
	}
	hostKeys, _, err := readSSHNameList(payload, next)
	if err != nil {
		return nil, nil, fmt.Errorf("parse server_host_key_algorithms: %w", err)
	}
	return kex, hostKeys, nil
}

func readSSHNameList(payload []byte, offset int) ([]string, int, error) {
	if offset+4 > len(payload) {
		return nil, offset, errors.New("truncated name-list length")
	}
	n := int(binary.BigEndian.Uint32(payload[offset : offset+4]))
	offset += 4
	if n < 0 || offset+n > len(payload) {
		return nil, offset, fmt.Errorf("name-list length %d exceeds payload", n)
	}
	if n == 0 {
		return []string{}, offset, nil
	}
	raw := string(payload[offset : offset+n])
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if s := strings.TrimSpace(p); s != "" {
			out = append(out, s)
		}
	}
	return out, offset + n, nil
}
