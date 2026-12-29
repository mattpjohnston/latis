package probe

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"sort"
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
	TargetTLS  TargetKind = "tls"
	TargetSSH  TargetKind = "ssh"
	TargetJWKS TargetKind = "jwks"
	TargetOIDC TargetKind = "oidc"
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

// Options configures live estate probing behavior.
type Options struct {
	Name               string
	InsecureSkipVerify bool
	Timeout            time.Duration
	Concurrency        int
	Vantage            Vantage
	Discovered         []DiscoveredTarget
	// EnforceExternalSSRF, when true and effective Vantage is VantageExternal,
	// blocks loopback, RFC 1918/ULA private IPs, CGNAT, and well-known NAT64
	// (64:ff9b::/96) across tls:// and ssh:// (jwks:// and oidc:// always block
	// private/CGNAT/NAT64). Cloud IMDS (including 100.100.100.200 and NAT64-embedded
	// IMDS), link-local, multicast, unspecified, 64:ff9b:1::/48, and reserved SSRF
	// prefixes are always blocked regardless of this setting or Vantage.
	EnforceExternalSSRF bool
}

// Report bundles raw TLS/SSH/JWKS wire probes with a canonical ScanResult for CBOM, SARIF, and rollup.
type Report struct {
	Scan          *model.ScanResult       `json:"scan"`
	Discovered    []DiscoveredTarget      `json:"discovered,omitempty"`
	TLSProbes     []verify.TLSProbeResult `json:"tls_probes"`
	SSHProbes     []SSHProbeResult        `json:"ssh_probes"`
	JWKSProbes    []JWKSProbeResult       `json:"jwks_probes,omitempty"`
	TargetsProbed int                     `json:"targets_probed"`
	Reachable     int                     `json:"reachable"`
	Unreachable   int                     `json:"unreachable"`
}

// ParseTarget validates and normalizes a live endpoint specification at the boundary.
// Supported forms: "tls://host[:port]", "ssh://host[:port]", "jwks://host[:port][/path]",
// "oidc://host[:port][/path]", or "host[:port]" (defaults to tls).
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
		case TargetJWKS:
			return parseJWKSOrOIDCTarget(TargetJWKS, raw, addr)
		case TargetOIDC:
			return parseJWKSOrOIDCTarget(TargetOIDC, raw, addr)
		default:
			return Target{}, fmt.Errorf("unsupported probe scheme %q (valid: tls, ssh, jwks, oidc)", scheme)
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

// Run executes concurrent live TLS and SSH probes and projects them into canonical
// Latis ScanResult assets and findings for CycloneDX 1.7 CBOM, SARIF, and rollup output.
func Run(ctx context.Context, targets []Target, opts Options, pol policy.Policy) (*Report, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if len(targets) == 0 {
		return nil, errors.New("at least one probe target is required")
	}
	if pol.Pack != "" && !pol.Pack.IsValid() {
		return nil, fmt.Errorf("invalid probe pack %q (valid: pqc, hardening, agent-sec, supply-chain, all)", pol.Pack)
	}
	if opts.Vantage != "" && !opts.Vantage.IsValid() {
		return nil, fmt.Errorf("invalid probe vantage %q (valid: external, internal)", opts.Vantage)
	}
	normTargets := make([]Target, len(targets))
	for i, t := range targets {
		kind := TargetKind(strings.ToLower(strings.TrimSpace(string(t.Kind))))
		if kind == "" {
			kind = TargetTLS
		}
		switch kind {
		case TargetTLS, TargetSSH, TargetJWKS, TargetOIDC:
		default:
			return nil, fmt.Errorf("unsupported probe target kind %q for %q (valid: tls, ssh, jwks, oidc)", t.Kind, t.Addr)
		}
		addr := strings.TrimSpace(t.Addr)
		if addr == "" {
			return nil, fmt.Errorf("empty probe target address for %s target at index %d", kind, i)
		}
		t.Kind = kind
		t.Addr = addr
		normTargets[i] = t
	}
	vantage := opts.Vantage.Effective()
	if opts.Name == "" {
		opts.Name = "live-estate"
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 5 * time.Second
	}
	if opts.Concurrency <= 0 {
		opts.Concurrency = 8
	}
	if opts.Concurrency > len(normTargets) {
		opts.Concurrency = len(normTargets)
	}

	pack := pol.EffectivePack()
	runPQC := pack.Includes(model.PackPQC)
	runHardening := pack.Includes(model.PackHardening)

	var ssrfPolicy verify.SSRFPolicy
	if opts.EnforceExternalSSRF && vantage == VantageExternal {
		ssrfPolicy = verify.SSRFPolicy{
			BlockLoopback: true,
			BlockPrivate:  true,
		}
	}

	start := time.Now()
	outcomes := make([]probeOutcome, len(normTargets))

	jobs := make(chan int, len(normTargets))
	for i := range normTargets {
		jobs <- i
	}
	close(jobs)

	var wg sync.WaitGroup
	for range opts.Concurrency {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range jobs {
				t := normTargets[idx]
				if ctxErr := ctx.Err(); ctxErr != nil {
					outcomes[idx] = incompleteProbeOutcome(t, ctxErr)
					continue
				}
				switch t.Kind {
				case TargetTLS:
					r := verify.ProbeTLSWithOptions(ctx, t.Addr, verify.ProbeTLSOptions{
						InsecureSkipVerify:     opts.InsecureSkipVerify,
						Timeout:                opts.Timeout,
						CheckCleartextFallback: runHardening,
						SSRFPolicy:             ssrfPolicy,
					})
					out := probeOutcome{target: t, tlsRes: &r}
					if r.ProbeIncomplete {
						out.probeIncomplete = true
						if ctxErr := ctx.Err(); ctxErr != nil {
							out.probeError = ctxErr.Error()
						} else {
							out.probeError = r.Error
						}
					}
					outcomes[idx] = out
				case TargetSSH:
					r := SSHWithOptions(ctx, t.Addr, opts.Timeout, ssrfPolicy)
					out := probeOutcome{target: t, sshRes: &r}
					if r.ProbeIncomplete {
						out.probeIncomplete = true
						if ctxErr := ctx.Err(); ctxErr != nil {
							out.probeError = ctxErr.Error()
						} else {
							out.probeError = r.Error
						}
					}
					outcomes[idx] = out
				case TargetJWKS, TargetOIDC:
					jwksPolicy := ssrfPolicy
					jwksPolicy.BlockPrivate = true
					r := JWKSWithOptions(ctx, t, opts.InsecureSkipVerify, opts.Timeout, pol, jwksPolicy)
					out := probeOutcome{target: t, jwksRes: &r}
					if r.ProbeIncomplete {
						out.probeIncomplete = true
						if ctxErr := ctx.Err(); ctxErr != nil {
							out.probeError = ctxErr.Error()
						} else {
							out.probeError = r.Error
						}
					}
					outcomes[idx] = out
				}
			}
		}()
	}
	wg.Wait()
	if runCtxErr := ctx.Err(); runCtxErr != nil {
		for idx, o := range outcomes {
			if o.tlsRes == nil && o.sshRes == nil && o.jwksRes == nil {
				outcomes[idx] = incompleteProbeOutcome(normTargets[idx], runCtxErr)
			}
		}
	}

	scan := &model.ScanResult{
		Repo:           opts.Name,
		Policy:         string(pol.Profile),
		Pack:           pack,
		FilesScanned:   len(targets),
		ActiveFindings: []model.Finding{},
		Assets:         []model.Asset{},
	}
	rep := &Report{
		Scan:          scan,
		TLSProbes:     []verify.TLSProbeResult{},
		SSHProbes:     []SSHProbeResult{},
		JWKSProbes:    []JWKSProbeResult{},
		TargetsProbed: len(targets),
	}
	if len(opts.Discovered) > 0 {
		rep.Discovered = append([]DiscoveredTarget(nil), opts.Discovered...)
	}

	discoveredByKey := indexDiscoveredByKey(opts.Discovered)
	results := make([]Result, 0, len(outcomes))
	for _, o := range outcomes {
		if o.tlsRes != nil {
			rep.TLSProbes = append(rep.TLSProbes, *o.tlsRes)
			reachable := o.tlsRes.Error == ""
			if reachable {
				rep.Reachable++
			} else {
				rep.Unreachable++
			}
			probeErr := o.probeError
			if probeErr == "" {
				probeErr = o.tlsRes.Error
			}
			results = append(results, Result{
				Target:            o.target,
				Reachable:         reachable,
				TCPConnected:      o.tlsRes.TCPConnected || reachable,
				DialedRemoteAddr:  o.tlsRes.DialedRemoteAddr,
				CleartextObserved: o.tlsRes.CleartextObserved,
				ProbeIncomplete:   o.probeIncomplete || o.tlsRes.ProbeIncomplete,
				ProbeError:        probeErr,
				Vantage:           vantage,
				TLS:               o.tlsRes,
			})
			if runPQC {
				dt, hasDiscovered := discoveredByKey[o.target.CanonicalKey()]
				suppressCleartextPQCError := runHardening && !o.probeIncomplete && o.tlsRes.Error != "" &&
					(o.tlsRes.CleartextObserved || (hasDiscovered && dt.DeclaredCleartext && !o.tlsRes.TCPConnected))
				if !suppressCleartextPQCError {
					evaluateTLSProbe(*o.tlsRes, pol, scan)
				}
			}
		}
		if o.sshRes != nil {
			rep.SSHProbes = append(rep.SSHProbes, *o.sshRes)
			reachable := o.sshRes.Error == ""
			if reachable {
				rep.Reachable++
			} else {
				rep.Unreachable++
			}
			probeErr := o.probeError
			if probeErr == "" {
				probeErr = o.sshRes.Error
			}
			results = append(results, Result{
				Target:           o.target,
				Reachable:        reachable,
				TCPConnected:     o.sshRes.TCPConnected || reachable,
				DialedRemoteAddr: o.sshRes.DialedRemoteAddr,
				ProbeIncomplete:  o.probeIncomplete || o.sshRes.ProbeIncomplete,
				ProbeError:       probeErr,
				Vantage:          vantage,
				SSH:              o.sshRes,
			})
			if runPQC {
				evaluateSSHProbe(*o.sshRes, pol, scan)
			}
		}
		if o.jwksRes != nil {
			rep.JWKSProbes = append(rep.JWKSProbes, *o.jwksRes)
			reachable := o.jwksRes.Error == ""
			if reachable {
				rep.Reachable++
			} else {
				rep.Unreachable++
			}
			probeErr := o.probeError
			if probeErr == "" {
				probeErr = o.jwksRes.Error
			}
			results = append(results, Result{
				Target:           o.target,
				Reachable:        reachable,
				TCPConnected:     o.jwksRes.TCPConnected || reachable,
				DialedRemoteAddr: o.jwksRes.DialedRemoteAddr,
				ProbeIncomplete:  o.probeIncomplete || o.jwksRes.ProbeIncomplete,
				ProbeError:       probeErr,
				Vantage:          vantage,
				JWKS:             o.jwksRes,
			})
			if runPQC {
				evaluateJWKSProbe(*o.jwksRes, pol, scan)
			}
		}
	}

	if runHardening {
		drift := DiffExposure(opts.Discovered, results, pol)
		scan.ActiveFindings = append(scan.ActiveFindings, drift...)
	}

	for i := range scan.ActiveFindings {
		(*policy.AuditStateLedger)(nil).ApplyFindingState(&scan.ActiveFindings[i])
	}
	scan.ActiveFindings = deduplicateAndSortProbeFindings(scan.ActiveFindings)

	scan.ElapsedMS = float64(time.Since(start).Microseconds()) / 1000.0
	return rep, nil
}

type probeOutcome struct {
	target          Target
	tlsRes          *verify.TLSProbeResult
	sshRes          *SSHProbeResult
	jwksRes         *JWKSProbeResult
	probeIncomplete bool
	probeError      string
}

func incompleteProbeOutcome(t Target, ctxErr error) probeOutcome {
	errMsg := ctxErr.Error()
	out := probeOutcome{
		target:          t,
		probeIncomplete: true,
		probeError:      errMsg,
	}
	switch t.Kind {
	case TargetTLS:
		out.tlsRes = &verify.TLSProbeResult{Target: t.Addr, ProbeIncomplete: true, Error: errMsg}
	case TargetSSH:
		out.sshRes = &SSHProbeResult{Target: t.Addr, ProbeIncomplete: true, Error: errMsg}
	case TargetJWKS, TargetOIDC:
		out.jwksRes = &JWKSProbeResult{Target: t.String(), URL: "https://" + t.Addr, ProbeIncomplete: true, Error: errMsg}
	}
	return out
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

func deduplicateAndSortProbeFindings(in []model.Finding) []model.Finding {
	if len(in) == 0 {
		return []model.Finding{}
	}
	type findingKey struct {
		rule model.RuleID
		file string
		line int
		fp   model.Fingerprint
	}
	seen := make(map[findingKey]bool, len(in))
	out := make([]model.Finding, 0, len(in))
	for _, f := range in {
		fk := findingKey{rule: f.RuleID, file: f.File, line: f.Line, fp: f.Fingerprint}
		if seen[fk] {
			continue
		}
		seen[fk] = true
		out = append(out, f)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].File != out[j].File {
			return out[i].File < out[j].File
		}
		if out[i].Line != out[j].Line {
			return out[i].Line < out[j].Line
		}
		if out[i].Fingerprint != out[j].Fingerprint {
			return out[i].Fingerprint < out[j].Fingerprint
		}
		return out[i].RuleID < out[j].RuleID
	})
	return out
}

func evaluateTLSProbe(r verify.TLSProbeResult, pol policy.Policy, scan *model.ScanResult) {
	fileRef := "tls://" + r.Target
	if r.Error != "" {
		scan.ActiveFindings = append(scan.ActiveFindings, model.Finding{
			Fingerprint:    policy.Fingerprint(policy.RuleTLSVersion, fileRef, "probe-error"),
			RuleID:         policy.RuleTLSVersion,
			File:           fileRef,
			Line:           1,
			Message:        fmt.Sprintf("Live TLS probe failed for %s: %s", r.Target, r.Error),
			Remediation:    "Verify endpoint reachability, TLS listener health, and certificate trust (or pass --insecure for internal self-signed staging targets).",
			Severity:       model.SeverityError,
			Posture:        model.PostureQuantumVulnerable,
			AuditStatus:    model.AuditNeedsValidation,
			EvidenceSource: model.EvidenceWire,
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
		if r.TLS12DowngradeAllowed {
			sev := model.SeverityWarning
			posture := model.PostureStopgap
			if pol.Profile == policy.ProfileCNSA20 || pol.ElevateAuthFindings {
				sev = model.SeverityError
				posture = model.PostureQuantumVulnerable
			}
			scan.ActiveFindings = append(scan.ActiveFindings, model.Finding{
				Fingerprint: policy.Fingerprint(policy.RuleTLSVersion, fileRef, "live-tls12-downgrade"),
				RuleID:      policy.RuleTLSVersion,
				File:        fileRef,
				Line:        1,
				Message:     fmt.Sprintf("Live endpoint %s negotiated TLS 1.3 but still allows TLS 1.2 downgrade", r.Target),
				Remediation: "Disable TLS 1.2 on this listener (set minimum protocol version to TLS 1.3) to prevent downgrade to classical-only key exchange.",
				Severity:    sev,
				Posture:     posture,
			})
		}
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
		if !pol.AllowClassicalStopgap && r.ClassicalFallback {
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

	if r.MTCActive {
		mtcPosture := model.PostureStopgap
		mtcLevel := 0
		if r.PQAuthAlgo != "" {
			mtcPosture = model.PosturePQCReady
			mtcLevel = 3
		}
		scan.Assets = append(scan.Assets, model.Asset{
			BomRef:           fmt.Sprintf("proto:%s:mtc", fileRef),
			Name:             "Merkle Tree Certificate (MTC)",
			AssetType:        "protocol",
			File:             fileRef,
			Posture:          mtcPosture,
			NISTQuantumLevel: mtcLevel,
			Protocol:         &model.ProtocolDetails{Type: "tls-mtc", Version: "draft-ietf-plants-merkle-tree-certs"},
		})
	}
	if flightRisk, warn := pol.EvaluateTLSFlightBytes(r.ServerFlightBytes); warn {
		scan.ActiveFindings = append(scan.ActiveFindings, model.Finding{
			Fingerprint: policy.Fingerprint(policy.RuleCertWeak, fileRef, "live-tls-flight-mtu"),
			RuleID:      policy.RuleCertWeak,
			File:        fileRef,
			Line:        1,
			Message:     fmt.Sprintf("Live TLS server handshake flight on %s is %d bytes (~%d TCP MSS segments, %s MTU/middlebox risk; cert chain %d bytes)", r.Target, r.ServerFlightBytes, r.ServerFlightSegmentsEst, flightRisk, r.CertChainBytes),
			Remediation: "Adopt Merkle Tree Certificates (draft-ietf-plants-merkle-tree-certs / TLS trust_anchors), enable RFC 8879 compress_certificate, or trim redundant intermediate certificates to keep PQ handshake flights within initial CWND.",
			Severity:    model.SeverityWarning,
			Posture:     model.PostureStopgap,
		})
	}

	chainDER := r.PeerCertChainDER
	if len(chainDER) == 0 && len(r.PeerCertDER) > 0 {
		chainDER = [][]byte{r.PeerCertDER}
	}
	for chainIdx, certDER := range chainDER {
		if len(certDER) == 0 {
			continue
		}
		c, ok := scanner.InspectDERCertificate(certDER, pol)
		if !ok {
			continue
		}
		scan.CertsInspected++
		assetName := fmt.Sprintf("%s (%s)", c.Subject, c.KeyAlgo)
		if c.IsMTC {
			assetName += " [MTC]"
		}
		scan.Assets = append(scan.Assets, model.Asset{
			BomRef:           fmt.Sprintf("cert:%s:%d", fileRef, chainIdx),
			Name:             assetName,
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
			role := "leaf"
			if chainIdx > 0 {
				role = fmt.Sprintf("intermediate #%d", chainIdx)
			}
			scan.ActiveFindings = append(scan.ActiveFindings, model.Finding{
				Fingerprint: policy.Fingerprint(policy.RuleCertWeak, fileRef, fmt.Sprintf("live-cert:%d:%s:%s", chainIdx, c.Subject, c.KeyAlgo)),
				RuleID:      policy.RuleCertWeak,
				File:        fileRef,
				Line:        1,
				Message:     fmt.Sprintf("Live TLS %s certificate on %s ('%s') uses %s (sig=%s, expires=%s)", role, r.Target, c.Subject, c.Vulnerability, c.SigAlgo, c.NotAfter.UTC().Format("2006-01-02")),
				Remediation: "Issue ML-DSA certificates for private PKI/mTLS or ECDSA P-384 / RSA-3072 interim stopgap certificates for public WebPKI across the full certificate chain.",
				Severity:    model.SeverityError,
				Posture:     c.Posture,
			})
		}
	}
}

func evaluateSSHProbe(r SSHProbeResult, pol policy.Policy, scan *model.ScanResult) {
	fileRef := "ssh://" + r.Target
	if r.Error != "" {
		scan.ActiveFindings = append(scan.ActiveFindings, model.Finding{
			Fingerprint:    policy.Fingerprint(policy.RuleSSHKEX, fileRef, "probe-error"),
			RuleID:         policy.RuleSSHKEX,
			File:           fileRef,
			Line:           1,
			Message:        fmt.Sprintf("Live SSH probe failed for %s: %s", r.Target, r.Error),
			Remediation:    "Verify SSH port reachability and banner/KEXINIT response.",
			Severity:       model.SeverityError,
			Posture:        model.PostureQuantumVulnerable,
			AuditStatus:    model.AuditNeedsValidation,
			EvidenceSource: model.EvidenceWire,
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
		d := pol.EvaluateSSHHostKey(hkJoined)

		scan.Assets = append(scan.Assets, model.Asset{
			BomRef:           fmt.Sprintf("alg:%s:hostkey", fileRef),
			Name:             hkJoined,
			AssetType:        "algorithm",
			Primitive:        "signature",
			File:             fileRef,
			Posture:          d.Posture,
			NISTQuantumLevel: d.NISTLevel,
		})
		if d.Reason != "" {
			sev := pol.AuthFindingSeverity(model.SeverityWarning)
			if d.Severity == model.SeverityError {
				sev = model.SeverityError
			}
			scan.ActiveFindings = append(scan.ActiveFindings, model.Finding{
				Fingerprint: policy.Fingerprint(policy.RuleSSHAuth, fileRef, "live-ssh-hostkey:"+hkJoined),
				RuleID:      policy.RuleSSHAuth,
				File:        fileRef,
				Line:        1,
				Message:     fmt.Sprintf("Live SSH endpoint %s advertises %s", r.Target, d.Reason),
				Remediation: "Migrate to OpenSSH 10.6+ composite ML-DSA host keys or `ecdsa-sha2-nistp384` interim stopgaps.",
				Severity:    sev,
				Posture:     d.Posture,
			})
		}
	}
}
