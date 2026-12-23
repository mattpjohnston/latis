package probe_test

import (
	"context"
	"crypto/elliptic"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/probe"
	"github.com/mattpjohnston/latis/internal/verify"
)

// TestLoop6_Blocking26_TargetSSHCancelDeadlineRaceAndDialedRemoteAddr reproduces
// Blocking #26a, #26b, and #26c:
//  1. #26a: TargetSSH against a silent listener with cancel() at 50ms (opts.Timeout=400ms)
//     exits promptly (well under 400ms), sets ProbeIncomplete=true, and emits
//     LATIS-HARD-004 (exposure-probe-incomplete).
//  2. #26b: TargetSSH against a silent listener with 30ms parent ctx deadline and 2s
//     opts.Timeout sets ProbeIncomplete=true and emits LATIS-HARD-004 on 20/20 iterations
//     (0/20 fail-open race).
//  3. #26c: TargetSSH records TCPConnected and DialedRemoteAddr and downgrades private
//     RFC1918 SSH endpoints under VantageExternal to AuditNeedsValidation.
func TestLoop6_Blocking26_TargetSSHCancelDeadlineRaceAndDialedRemoteAddr(t *testing.T) {
	t.Parallel()
	hardPol, err := policy.Default("")
	if err != nil {
		t.Fatal(err)
	}
	hardPol.Pack = model.PackHardening

	t.Run("26a_ssh_cancel_exits_promptly_and_emits_incomplete", func(t *testing.T) {
		silentAddr, stopSilent := startSilentTCPListener(t)
		defer stopSilent()

		sshTarget := probe.Target{Kind: probe.TargetSSH, Addr: silentAddr}
		ctx, cancel := context.WithCancel(t.Context())
		time.AfterFunc(50*time.Millisecond, cancel)

		start := time.Now()
		rep, runErr := probe.Run(ctx, []probe.Target{sshTarget}, probe.Options{
			Name:        "loop6-26a-ssh-cancel",
			Timeout:     400 * time.Millisecond,
			Concurrency: 1,
			Vantage:     probe.VantageExternal,
		}, hardPol)
		elapsed := time.Since(start)
		if runErr != nil {
			t.Fatalf("probe.Run: %v", runErr)
		}
		if invErr := rep.Scan.ValidateInvariants(); invErr != nil {
			t.Fatalf("ScanResult violated invariants: %v", invErr)
		}
		if elapsed >= 350*time.Millisecond {
			t.Fatalf("TargetSSH cancel hung for %v (want well under 400ms opts.Timeout)", elapsed)
		}
		if len(rep.SSHProbes) != 1 {
			t.Fatalf("expected 1 SSH probe result, got %d", len(rep.SSHProbes))
		}
		sp := rep.SSHProbes[0]
		if !sp.TCPConnected || sp.DialedRemoteAddr != silentAddr || !sp.ProbeIncomplete {
			t.Fatalf("expected TCPConnected=true, DialedRemoteAddr=%q, ProbeIncomplete=true; got %+v", silentAddr, sp)
		}

		wantFP := policy.Fingerprint(policy.RuleHardeningExposureDrift, sshTarget.CanonicalKey(), "exposure-probe-incomplete")
		if len(rep.Scan.ActiveFindings) != 1 || rep.Scan.ActiveFindings[0].Fingerprint != wantFP {
			t.Fatalf("expected LATIS-HARD-004 exposure-probe-incomplete (%s), got %+v", wantFP, rep.Scan.ActiveFindings)
		}
		f := rep.Scan.ActiveFindings[0]
		if f.RuleID != policy.RuleHardeningExposureDrift || f.Severity != model.SeverityError ||
			f.AuditStatus != model.AuditNeedsValidation || f.EvidenceSource != model.EvidenceWire {
			t.Fatalf("unexpected finding attributes: %+v", f)
		}
	})

	t.Run("26b_ssh_deadline_race_20_of_20_fail_closed", func(t *testing.T) {
		silentAddr, stopSilent := startSilentTCPListener(t)
		defer stopSilent()

		sshTarget := probe.Target{Kind: probe.TargetSSH, Addr: silentAddr}
		wantFP := policy.Fingerprint(policy.RuleHardeningExposureDrift, sshTarget.CanonicalKey(), "exposure-probe-incomplete")

		for iter := range 20 {
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Millisecond)
			start := time.Now()
			rep, runErr := probe.Run(ctx, []probe.Target{sshTarget}, probe.Options{
				Name:        "loop6-26b-ssh-deadline-race",
				Timeout:     2 * time.Second,
				Concurrency: 1,
				Vantage:     probe.VantageExternal,
			}, hardPol)
			elapsed := time.Since(start)
			cancel()

			if runErr != nil {
				t.Fatalf("iter %d: probe.Run: %v", iter, runErr)
			}
			if elapsed >= 500*time.Millisecond {
				t.Fatalf("iter %d: SSH deadline took %v (want well under 2s opts.Timeout)", iter, elapsed)
			}
			if len(rep.SSHProbes) != 1 {
				t.Fatalf("iter %d: expected 1 SSH probe result, got %d", iter, len(rep.SSHProbes))
			}
			sp := rep.SSHProbes[0]
			if !sp.TCPConnected || sp.DialedRemoteAddr != silentAddr || !sp.ProbeIncomplete {
				t.Fatalf("iter %d: expected TCPConnected=true, DialedRemoteAddr=%q, ProbeIncomplete=true; got %+v", iter, silentAddr, sp)
			}
			foundIncomplete := false
			for _, f := range rep.Scan.ActiveFindings {
				if f.RuleID == policy.RuleHardeningExposureDrift && f.Fingerprint == wantFP &&
					f.Severity == model.SeverityError && f.AuditStatus == model.AuditNeedsValidation {
					foundIncomplete = true
					break
				}
			}
			if !foundIncomplete {
				t.Fatalf("iter %d: fail-open on SSH parent ctx deadline race; findings=%+v", iter, rep.Scan.ActiveFindings)
			}
		}
	})

	t.Run("26_control_per_target_ssh_timeout_under_healthy_parent_ctx_not_incomplete", func(t *testing.T) {
		silentAddr, stopSilent := startSilentTCPListener(t)
		defer stopSilent()

		sshTarget := probe.Target{Kind: probe.TargetSSH, Addr: silentAddr}
		discovered := []probe.DiscoveredTarget{
			{
				Target:           sshTarget,
				SourceFile:       "ssh/sshd_config",
				SourceKind:       "ssh",
				Line:             4,
				DeclaredExposure: model.ExposurePrivate,
				ExposureLayer:    probe.ExposureLayerTransport,
			},
		}

		parentCtx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()

		rep, runErr := probe.Run(parentCtx, []probe.Target{sshTarget}, probe.Options{
			Name:        "loop6-26-control-per-target",
			Timeout:     80 * time.Millisecond,
			Concurrency: 1,
			Vantage:     probe.VantageExternal,
			Discovered:  discovered,
		}, hardPol)
		if runErr != nil {
			t.Fatalf("probe.Run: %v", runErr)
		}
		if len(rep.SSHProbes) != 1 {
			t.Fatalf("expected 1 SSH probe, got %d", len(rep.SSHProbes))
		}
		sp := rep.SSHProbes[0]
		if !sp.TCPConnected || sp.DialedRemoteAddr != silentAddr || sp.ProbeIncomplete {
			t.Fatalf("expected TCPConnected=true, DialedRemoteAddr=%q, ProbeIncomplete=false; got %+v", silentAddr, sp)
		}
		wantShadowFP := policy.Fingerprint(policy.RuleHardeningExposureDrift, sshTarget.CanonicalKey(), "shadow-public-exposure")
		if len(rep.Scan.ActiveFindings) != 1 || rep.Scan.ActiveFindings[0].Fingerprint != wantShadowFP {
			t.Fatalf("expected only shadow-public-exposure (%s), got %+v", wantShadowFP, rep.Scan.ActiveFindings)
		}
	})

	t.Run("26c_ssh_dialed_remote_addr_and_private_rfc1918_downgrade", func(t *testing.T) {
		ln := startLoopbackSSH(t, t.Context(), "SSH-2.0-OpenSSH_10.6", []string{"mlkem768x25519-sha256"}, []string{"ssh-mldsa44-ed25519"})
		sshTarget := probe.Target{Kind: probe.TargetSSH, Addr: ln.Addr().String()}

		rep, runErr := probe.Run(t.Context(), []probe.Target{sshTarget}, probe.Options{
			Name:        "loop6-26c-live",
			Timeout:     2 * time.Second,
			Concurrency: 1,
			Vantage:     probe.VantageExternal,
		}, hardPol)
		if runErr != nil {
			t.Fatalf("probe.Run: %v", runErr)
		}
		if len(rep.SSHProbes) != 1 || !rep.SSHProbes[0].TCPConnected || rep.SSHProbes[0].DialedRemoteAddr != ln.Addr().String() {
			t.Fatalf("expected live SSHProbeResult TCPConnected=true and DialedRemoteAddr=%q, got %+v", ln.Addr().String(), rep.SSHProbes)
		}

		// Private hostname resolving to RFC1918 IP under VantageExternal must downgrade to AuditNeedsValidation
		// even when TCPConnected and DialedRemoteAddr are populated only on res.SSH.
		bastionTarget := probe.Target{Kind: probe.TargetSSH, Addr: "bastion.corp.example:22"}
		discovered := []probe.DiscoveredTarget{
			{
				Target:           bastionTarget,
				SourceFile:       "ssh/ssh_config",
				SourceKind:       "ssh",
				Line:             10,
				DeclaredExposure: model.ExposurePrivate,
				ExposureLayer:    probe.ExposureLayerTransport,
			},
		}
		results := []probe.Result{
			{
				Target:    bastionTarget,
				Reachable: false,
				Vantage:   probe.VantageExternal,
				SSH: &probe.SSHProbeResult{
					Target:           "bastion.corp.example:22",
					TCPConnected:     true,
					DialedRemoteAddr: "10.20.30.40:22",
					Error:            "EOF",
				},
			},
		}
		findings := probe.DiffExposure(discovered, results, hardPol)
		if len(findings) != 1 {
			t.Fatalf("expected 1 shadow-public finding for private SSH resolving to RFC1918, got %+v", findings)
		}
		if findings[0].AuditStatus != model.AuditNeedsValidation || !strings.Contains(findings[0].Message, "10.20.30.40") {
			t.Fatalf("expected AuditNeedsValidation mentioning 10.20.30.40, got %+v", findings[0])
		}

		// DiffExposure must also treat res.SSH.ProbeIncomplete=true as incomplete directly.
		incompleteResults := []probe.Result{
			{
				Target:  bastionTarget,
				Vantage: probe.VantageExternal,
				SSH: &probe.SSHProbeResult{
					Target:          "bastion.corp.example:22",
					ProbeIncomplete: true,
					Error:           "context canceled",
				},
			},
		}
		incompleteFindings := probe.DiffExposure(discovered, incompleteResults, hardPol)
		wantIncFP := policy.Fingerprint(policy.RuleHardeningExposureDrift, bastionTarget.CanonicalKey(), "exposure-probe-incomplete")
		if len(incompleteFindings) != 1 || incompleteFindings[0].Fingerprint != wantIncFP {
			t.Fatalf("expected exposure-probe-incomplete (%s) from res.SSH.ProbeIncomplete, got %+v", wantIncFP, incompleteFindings)
		}
	})
}

// TestLoop6_Blocking27_DeclaredCleartextLiveTLSFailuresNotSuppressedUnderPackAll reproduces
// Blocking #27: under --pack all, a discovered DeclaredCleartext=true, DeclaredExposure=public
// target whose live listener accepts TCP and fails TLS (untrusted cert without --insecure, or
// legacy TLS 1.0) MUST emit LATIS-TLS-001 instead of silently returning 0 findings, while a
// closed/unreachable DeclaredCleartext=true target continues suppressing bogus PQC errors.
func TestLoop6_Blocking27_DeclaredCleartextLiveTLSFailuresNotSuppressedUnderPackAll(t *testing.T) {
	t.Parallel()
	allPol, err := policy.Default("")
	if err != nil {
		t.Fatal(err)
	}
	allPol.Pack = model.PackAll

	cert := generateTestCert(t, elliptic.P384(), "cleartext-port-tls.example.com")

	t.Run("untrusted_cert_on_declared_cleartext_emits_tls001", func(t *testing.T) {
		ln := startLoopbackTLS(t, t.Context(), cert, []tls.CurveID{tls.X25519MLKEM768})
		target := probe.Target{Kind: probe.TargetTLS, Addr: ln.Addr().String()}
		discovered := []probe.DiscoveredTarget{
			{
				Target:            target,
				SourceFile:        "nginx/port80.conf",
				SourceKind:        "nginx",
				Line:              5,
				DeclaredExposure:  model.ExposurePublic,
				ExposureLayer:     probe.ExposureLayerTransport,
				DeclaredCleartext: true,
			},
		}

		rep, runErr := probe.Run(t.Context(), []probe.Target{target}, probe.Options{
			Name:               "loop6-27-untrusted-cert",
			InsecureSkipVerify: false,
			Timeout:            2 * time.Second,
			Concurrency:        1,
			Vantage:            probe.VantageExternal,
			Discovered:         discovered,
		}, allPol)
		if runErr != nil {
			t.Fatalf("probe.Run: %v", runErr)
		}
		if len(rep.TLSProbes) != 1 || !rep.TLSProbes[0].TCPConnected || rep.TLSProbes[0].CleartextObserved || rep.TLSProbes[0].Error == "" {
			t.Fatalf("expected TCPConnected=true, CleartextObserved=false, non-empty Error; got %+v", rep.TLSProbes)
		}

		hasTLS001 := false
		for _, f := range rep.Scan.ActiveFindings {
			if f.RuleID == policy.RuleTLSVersion {
				hasTLS001 = true
				break
			}
		}
		if !hasTLS001 {
			t.Fatalf("expected PQC %s finding for untrusted cert on DeclaredCleartext=true target under --pack all, got %+v", policy.RuleTLSVersion, rep.Scan.ActiveFindings)
		}
	})

	t.Run("tls10_on_declared_cleartext_emits_tls001", func(t *testing.T) {
		rawLn, listenErr := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
		if listenErr != nil {
			t.Fatalf("listen tls10: %v", listenErr)
		}
		tls10Ln := tls.NewListener(rawLn, &tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion:   tls.VersionTLS10, // latis-exempt: intentional legacy TLS 1.0 server fixture
			MaxVersion:   tls.VersionTLS10, // latis-exempt: intentional legacy TLS 1.0 server fixture
		})
		t.Cleanup(func() { _ = tls10Ln.Close() })
		go func() {
			for {
				c, acceptErr := tls10Ln.Accept()
				if acceptErr != nil {
					return
				}
				go func(conn net.Conn) {
					defer func() { _ = conn.Close() }()
					if tc, ok := conn.(*tls.Conn); ok {
						_ = tc.HandshakeContext(t.Context())
					}
				}(c)
			}
		}()

		target := probe.Target{Kind: probe.TargetTLS, Addr: tls10Ln.Addr().String()}
		discovered := []probe.DiscoveredTarget{
			{
				Target:            target,
				SourceFile:        "nginx/port80-tls10.conf",
				SourceKind:        "nginx",
				Line:              5,
				DeclaredExposure:  model.ExposurePublic,
				ExposureLayer:     probe.ExposureLayerTransport,
				DeclaredCleartext: true,
			},
		}

		rep, runErr := probe.Run(t.Context(), []probe.Target{target}, probe.Options{
			Name:               "loop6-27-tls10",
			InsecureSkipVerify: true,
			Timeout:            2 * time.Second,
			Concurrency:        1,
			Vantage:            probe.VantageExternal,
			Discovered:         discovered,
		}, allPol)
		if runErr != nil {
			t.Fatalf("probe.Run: %v", runErr)
		}
		if len(rep.TLSProbes) != 1 || !rep.TLSProbes[0].TCPConnected || rep.TLSProbes[0].CleartextObserved || rep.TLSProbes[0].Error == "" {
			t.Fatalf("expected TCPConnected=true, CleartextObserved=false, non-empty Error; got %+v", rep.TLSProbes)
		}

		hasTLS001 := false
		for _, f := range rep.Scan.ActiveFindings {
			if f.RuleID == policy.RuleTLSVersion {
				hasTLS001 = true
				break
			}
		}
		if !hasTLS001 {
			t.Fatalf("expected PQC %s finding for TLS 1.0 failure on DeclaredCleartext=true target under --pack all, got %+v", policy.RuleTLSVersion, rep.Scan.ActiveFindings)
		}
	})

	t.Run("unreachable_closed_declared_cleartext_still_suppresses_tls001", func(t *testing.T) {
		ln, listenErr := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
		if listenErr != nil {
			t.Fatal(listenErr)
		}
		closedAddr := ln.Addr().String()
		_ = ln.Close()

		target := probe.Target{Kind: probe.TargetTLS, Addr: closedAddr}
		discovered := []probe.DiscoveredTarget{
			{
				Target:            target,
				SourceFile:        "nginx/closed-port80.conf",
				SourceKind:        "nginx",
				Line:              5,
				DeclaredExposure:  model.ExposurePublic,
				ExposureLayer:     probe.ExposureLayerTransport,
				DeclaredCleartext: true,
			},
		}

		rep, runErr := probe.Run(t.Context(), []probe.Target{target}, probe.Options{
			Name:        "loop6-27-closed",
			Timeout:     2 * time.Second,
			Concurrency: 1,
			Vantage:     probe.VantageExternal,
			Discovered:  discovered,
		}, allPol)
		if runErr != nil {
			t.Fatalf("probe.Run: %v", runErr)
		}
		if len(rep.TLSProbes) != 1 || rep.TLSProbes[0].TCPConnected || rep.TLSProbes[0].ProbeIncomplete {
			t.Fatalf("expected TCPConnected=false, ProbeIncomplete=false on closed port; got %+v", rep.TLSProbes)
		}
		if len(rep.Scan.ActiveFindings) != 0 {
			t.Fatalf("expected closed DeclaredCleartext=true port under --pack all to emit 0 findings, got %+v", rep.Scan.ActiveFindings)
		}
	})
}

// TestLoop6_Blocking28_VerifySecondaryDowngradeParentCtxFailClosed reproduces Blocking #28:
// when connection 1 (primary PQC TLS 1.3 handshake) succeeds but a secondary downgrade probe
// (connection 2 classical fallback OR connection 3 TLS 1.2 downgrade) stalls past the parent
// ctx deadline, verify.ProbeTLSWithOptions MUST set ProbeIncomplete=true and a non-empty Error
// instead of silently returning ClassicalFallback=false, TLS12DowngradeAllowed=false.
func TestLoop6_Blocking28_VerifySecondaryDowngradeParentCtxFailClosed(t *testing.T) {
	t.Parallel()
	cert := generateTestCert(t, elliptic.P384(), "downgrade-stall.local")

	startStallingDowngradeServer := func(t *testing.T, stallConnNum int32) (string, func()) {
		t.Helper()
		ln, listenErr := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
		if listenErr != nil {
			t.Fatalf("listen: %v", listenErr)
		}
		stop := make(chan struct{})
		var connCount atomic.Int32
		var wg sync.WaitGroup
		go func() {
			for {
				c, acceptErr := ln.Accept()
				if acceptErr != nil {
					return
				}
				n := connCount.Add(1)
				wg.Add(1)
				go func(conn net.Conn, idx int32) {
					defer wg.Done()
					defer func() { _ = conn.Close() }()
					if idx == stallConnNum {
						<-stop
						return
					}
					srvConn := tls.Server(conn, &tls.Config{
						Certificates:     []tls.Certificate{cert},
						MinVersion:       tls.VersionTLS12,                              // latis-exempt: downgrade-probe server fixture
						CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}, // latis-exempt: intentional classical fallback fixture
					})
					_ = srvConn.HandshakeContext(t.Context())
				}(c, n)
			}
		}()
		return ln.Addr().String(), func() {
			close(stop)
			_ = ln.Close()
			wg.Wait()
		}
	}

	t.Run("conn2_classical_probe_stalls_past_parent_ctx_deadline", func(t *testing.T) {
		addr, cleanup := startStallingDowngradeServer(t, 2)
		defer cleanup()

		ctx, cancel := context.WithTimeout(t.Context(), 800*time.Millisecond)
		defer cancel()

		res := verify.ProbeTLSWithOptions(ctx, addr, verify.ProbeTLSOptions{
			InsecureSkipVerify: true,
			Timeout:            5 * time.Second,
		})
		if !res.ProbeIncomplete {
			t.Fatalf("expected ProbeIncomplete=true when conn2 stalls past parent ctx deadline, got %+v", res)
		}
		if res.Error == "" {
			t.Fatalf("expected non-empty Error when conn2 stalls past parent ctx deadline, got %+v", res)
		}
		if res.TLSVersion != "TLS 1.3" || !res.PQCKEXActive {
			t.Fatalf("expected conn1 primary handshake to have succeeded (TLS 1.3 PQC), got %+v", res)
		}
	})

	t.Run("conn3_tls12_probe_stalls_past_parent_ctx_deadline", func(t *testing.T) {
		addr, cleanup := startStallingDowngradeServer(t, 3)
		defer cleanup()

		ctx, cancel := context.WithTimeout(t.Context(), 800*time.Millisecond)
		defer cancel()

		res := verify.ProbeTLSWithOptions(ctx, addr, verify.ProbeTLSOptions{
			InsecureSkipVerify: true,
			Timeout:            5 * time.Second,
		})
		if !res.ProbeIncomplete {
			t.Fatalf("expected ProbeIncomplete=true when conn3 stalls past parent ctx deadline, got %+v", res)
		}
		if res.Error == "" {
			t.Fatalf("expected non-empty Error when conn3 stalls past parent ctx deadline, got %+v", res)
		}
	})

	t.Run("probe_run_fails_closed_under_pqc_and_hardening_when_conn2_stalls", func(t *testing.T) {
		pqcPol, err := policy.Default(string(policy.ProfileNSAHybrid2026))
		if err != nil {
			t.Fatal(err)
		}
		pqcPol.Pack = model.PackPQC

		hardPol, err := policy.Default(string(policy.ProfileNSAHybrid2026))
		if err != nil {
			t.Fatal(err)
		}
		hardPol.Pack = model.PackHardening

		// Under --pack pqc: must emit LATIS-TLS-001 (NOT 0 findings).
		addr1, cleanup1 := startStallingDowngradeServer(t, 2)
		defer cleanup1()
		ctx1, cancel1 := context.WithTimeout(t.Context(), 800*time.Millisecond)
		defer cancel1()
		repPQC, err := probe.Run(ctx1, []probe.Target{{Kind: probe.TargetTLS, Addr: addr1}}, probe.Options{
			Name:               "loop6-28-pqc",
			InsecureSkipVerify: true,
			Timeout:            5 * time.Second,
			Concurrency:        1,
		}, pqcPol)
		if err != nil {
			t.Fatalf("probe.Run(pqc): %v", err)
		}
		if len(repPQC.Scan.ActiveFindings) == 0 || repPQC.Scan.ActiveFindings[0].RuleID != policy.RuleTLSVersion {
			t.Fatalf("expected %s finding under --pack pqc when downgrade probe hits parent ctx deadline, got %+v", policy.RuleTLSVersion, repPQC.Scan.ActiveFindings)
		}

		// Under --pack hardening: must emit LATIS-HARD-004 exposure-probe-incomplete.
		addr2, cleanup2 := startStallingDowngradeServer(t, 2)
		defer cleanup2()
		ctx2, cancel2 := context.WithTimeout(t.Context(), 800*time.Millisecond)
		defer cancel2()
		repHard, err := probe.Run(ctx2, []probe.Target{{Kind: probe.TargetTLS, Addr: addr2}}, probe.Options{
			Name:               "loop6-28-hardening",
			InsecureSkipVerify: true,
			Timeout:            5 * time.Second,
			Concurrency:        1,
		}, hardPol)
		if err != nil {
			t.Fatalf("probe.Run(hardening): %v", err)
		}
		wantFP := policy.Fingerprint(policy.RuleHardeningExposureDrift, (probe.Target{Kind: probe.TargetTLS, Addr: addr2}).CanonicalKey(), "exposure-probe-incomplete")
		if len(repHard.Scan.ActiveFindings) != 1 || repHard.Scan.ActiveFindings[0].Fingerprint != wantFP {
			t.Fatalf("expected LATIS-HARD-004 exposure-probe-incomplete (%s) under --pack hardening, got %+v", wantFP, repHard.Scan.ActiveFindings)
		}
	})
}

// TestLoop6_Nits2_3_4_SSRFNat64Teredo_LoopbackHostPin_TargetKindValidation reproduces
// Nits 2, 3, and 4:
//   - Nit 2: 64:ff9b:1::/48 unconditionally denied in discover.go, and Teredo 2001::/32
//     blocked in both discover.go and jwks.go.
//   - Nit 3: JWKS loopbackOK pins BOTH port AND exact loopback host/IP equality so
//     127.0.0.1:<p> cannot redirect or follow jwks_uri to 127.0.0.2:<p>.
//   - Nit 4: probe.Run normalizes empty Target.Kind == "" to TargetTLS and returns an
//     explicit error on unrecognized non-empty Target.Kind (e.g. "bogus").
func TestLoop6_Nits2_3_4_SSRFNat64Teredo_LoopbackHostPin_TargetKindValidation(t *testing.T) {
	t.Parallel()
	pol, err := policy.Default("")
	if err != nil {
		t.Fatal(err)
	}

	t.Run("nit2_nat64_local_use_and_teredo_blocked_in_discover_and_jwks", func(t *testing.T) {
		root := t.TempDir()

		writeDiscoverFixture(t, root, "nginx/ipv6-ssrf.conf", `
http {
  server {
    listen 443 ssl;
    server_name 64:ff9b:1::1 64:ff9b:1::a9fe:a9fe:0:0 64:ff9b:1::198.51.100.1 2001::1 2001:0:4136:e378:8000:63bf:3fff:fdd2 2001:db8::1 safe-ipv6.example.com;
  }
}
`)
		writeDiscoverFixture(t, root, "mesh/jwks-ipv6-ssrf.yaml", `
apiVersion: security.istio.io/v1
kind: RequestAuthentication
metadata:
  name: ipv6-ssrf-jwks
spec:
  jwtRules:
    - jwksUri: https://[64:ff9b:1::1]/jwks.json
    - jwksUri: https://[64:ff9b:1::a9fe:a9fe:0:0]/jwks.json
    - jwksUri: https://[2001::1]/jwks.json
    - jwksUri: https://[2001:0:4136:e378:8000:63bf:3fff:fdd2]/jwks.json
    - jwksUri: https://[2001:db8::1]/jwks.json
    - jwksUri: https://idp-v6-safe.example.com/jwks.json
`)

		got, discErr := probe.Discover(root)
		if discErr != nil {
			t.Fatalf("Discover: %v", discErr)
		}
		gotSet := make(map[string]bool, len(got))
		for _, dt := range got {
			gotSet[dt.Target.String()] = true
		}
		wantOnly := map[string]bool{
			"tls://[2001:db8::1]:443":                      true,
			"tls://safe-ipv6.example.com:443":              true,
			"jwks://[2001:db8::1]:443/jwks.json":           true,
			"jwks://idp-v6-safe.example.com:443/jwks.json": true,
		}
		if len(gotSet) != len(wantOnly) {
			t.Fatalf("expected only safe targets %v (blocking 64:ff9b:1::/48 and 2001::/32), got %v", wantOnly, gotSet)
		}
		for want := range wantOnly {
			if !gotSet[want] {
				t.Fatalf("missing expected safe target %s in %v", want, gotSet)
			}
		}

		// Direct probe.JWKS SSRF check must refuse 64:ff9b:1::/48 and Teredo 2001::/32 before dialing.
		for _, blocked := range []string{
			"jwks://[64:ff9b:1::1]:443/jwks.json",
			"jwks://[64:ff9b:1::a9fe:a9fe:0:0]:443/jwks.json",
			"jwks://[2001::1]:443/jwks.json",
			"jwks://[2001:0:4136:e378:8000:63bf:3fff:fdd2]:443/jwks.json",
		} {
			target, parseErr := probe.ParseTarget(blocked)
			if parseErr != nil {
				t.Fatalf("ParseTarget(%q): %v", blocked, parseErr)
			}
			res := probe.JWKS(t.Context(), target, true, time.Second, pol)
			if !strings.Contains(res.Error, "refusing connection to disallowed IP") {
				t.Fatalf("JWKS(%q): expected SSRF refusal error, got %+v", blocked, res)
			}
		}
	})

	t.Run("nit3_jwks_loopback_redirect_to_different_loopback_ip_same_port_blocked", func(t *testing.T) {
		var srv *httptest.Server
		mux := http.NewServeMux()
		mux.HandleFunc("/jwks.json", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"keys": []map[string]any{
					{"kty": "AKP", "kid": "pq-1", "use": "sig", "alg": "ML-DSA-65"},
				},
			})
		})
		mux.HandleFunc("/redirect-pivot", func(w http.ResponseWriter, r *http.Request) {
			_, port, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "https://"))
			http.Redirect(w, r, fmt.Sprintf("https://127.0.0.2:%s/jwks.json", port), http.StatusFound)
		})
		mux.HandleFunc("/redirect-same-host", func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, srv.URL+"/jwks.json", http.StatusFound)
		})
		mux.HandleFunc("/oidc-pivot/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
			_, port, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "https://"))
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer":   srv.URL,
				"jwks_uri": fmt.Sprintf("https://127.0.0.2:%s/jwks.json", port),
			})
		})

		srv = httptest.NewTLSServer(mux)
		defer srv.Close()

		hostPort := strings.TrimPrefix(srv.URL, "https://")
		host, _, _ := net.SplitHostPort(hostPort)
		if host != "127.0.0.1" {
			t.Fatalf("expected httptest TLS server on 127.0.0.1, got %q", hostPort)
		}

		// Redirect from 127.0.0.1:<p> -> 127.0.0.2:<p> MUST be refused.
		pivotTarget, parseErr := probe.ParseTarget("jwks://" + hostPort + "/redirect-pivot")
		if parseErr != nil {
			t.Fatal(parseErr)
		}
		pivotRes := probe.JWKS(t.Context(), pivotTarget, true, 2*time.Second, pol)
		if !strings.Contains(pivotRes.Error, "refusing connection to disallowed IP 127.0.0.2") {
			t.Fatalf("expected loopback host pivot redirect to 127.0.0.2 to be refused, got %+v", pivotRes)
		}

		// OIDC jwks_uri from 127.0.0.1:<p> -> 127.0.0.2:<p> MUST also be refused.
		oidcPivotTarget, parseErr := probe.ParseTarget("oidc://" + hostPort + "/oidc-pivot")
		if parseErr != nil {
			t.Fatal(parseErr)
		}
		oidcPivotRes := probe.JWKS(t.Context(), oidcPivotTarget, true, 2*time.Second, pol)
		if !strings.Contains(oidcPivotRes.Error, "refusing connection to disallowed IP 127.0.0.2") {
			t.Fatalf("expected OIDC jwks_uri loopback host pivot to 127.0.0.2 to be refused, got %+v", oidcPivotRes)
		}

		// Control: same-host same-port redirect 127.0.0.1:<p> -> 127.0.0.1:<p> MUST succeed.
		sameHostTarget, parseErr := probe.ParseTarget("jwks://" + hostPort + "/redirect-same-host")
		if parseErr != nil {
			t.Fatal(parseErr)
		}
		sameHostRes := probe.JWKS(t.Context(), sameHostTarget, true, 2*time.Second, pol)
		if sameHostRes.Error != "" || !sameHostRes.PQCAuthActive {
			t.Fatalf("expected same-host same-port loopback redirect to succeed, got %+v", sameHostRes)
		}
	})

	t.Run("nit4_empty_target_kind_normalized_to_tls_and_invalid_kind_errors", func(t *testing.T) {
		cert := generateTestCert(t, elliptic.P384(), "default-kind.local")
		ln := startLoopbackTLS(t, t.Context(), cert, []tls.CurveID{tls.X25519MLKEM768})

		// Empty Kind "" MUST normalize to TargetTLS and actually probe the listener.
		rep, runErr := probe.Run(t.Context(), []probe.Target{{Addr: ln.Addr().String()}}, probe.Options{
			Name:               "loop6-nit4-empty-kind",
			InsecureSkipVerify: true,
			Timeout:            2 * time.Second,
			Concurrency:        1,
		}, pol)
		if runErr != nil {
			t.Fatalf("probe.Run(empty Kind): %v", runErr)
		}
		if rep.TargetsProbed != 1 || rep.Reachable != 1 || len(rep.TLSProbes) != 1 || !rep.TLSProbes[0].PQCKEXActive {
			t.Fatalf("expected empty Target.Kind to normalize to TargetTLS and probe live listener, got %+v", rep)
		}

		// Empty Kind "" with canceled ctx MUST still fail closed (not be silently dropped).
		hardPol, err := policy.Default("")
		if err != nil {
			t.Fatal(err)
		}
		hardPol.Pack = model.PackHardening
		canceledCtx, cancel := context.WithCancel(t.Context())
		cancel()
		canceledRep, runErr := probe.Run(canceledCtx, []probe.Target{{Addr: ln.Addr().String()}}, probe.Options{
			Name:        "loop6-nit4-empty-kind-canceled",
			Timeout:     2 * time.Second,
			Concurrency: 1,
		}, hardPol)
		if runErr != nil {
			t.Fatalf("probe.Run(empty Kind canceled): %v", runErr)
		}
		if len(canceledRep.TLSProbes) != 1 || len(canceledRep.Scan.ActiveFindings) != 1 {
			t.Fatalf("expected canceled empty-Kind target to emit 1 incomplete TLS probe & finding, got probes=%+v findings=%+v", canceledRep.TLSProbes, canceledRep.Scan.ActiveFindings)
		}

		// Invalid non-empty Target.Kind "bogus" MUST return an explicit error.
		if _, err := probe.Run(t.Context(), []probe.Target{{Kind: probe.TargetKind("bogus"), Addr: "127.0.0.1:443"}}, probe.Options{
			Name:    "loop6-nit4-bogus-kind",
			Timeout: time.Second,
		}, pol); err == nil || !strings.Contains(err.Error(), "unsupported probe target kind") {
			t.Fatalf("expected explicit error for Target.Kind=%q, got %v", "bogus", err)
		}
	})
}
