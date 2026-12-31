package probe_test

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/probe"
	"github.com/mattpjohnston/latis/internal/verify"
)

func startSilentTCPListener(t *testing.T) (addr string, cleanup func()) {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen silent: %v", err)
	}
	stop := make(chan struct{})
	acceptDone := make(chan struct{})
	var wg sync.WaitGroup
	go func() {
		defer close(acceptDone)
		for {
			c, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			wg.Add(1)
			go func(conn net.Conn) {
				defer wg.Done()
				defer func() { _ = conn.Close() }()
				<-stop
			}(c)
		}
	}()
	return ln.Addr().String(), func() {
		close(stop)
		_ = ln.Close()
		<-acceptDone
		wg.Wait()
	}
}

func startAcceptEOFListener(t *testing.T) (addr string, cleanup func()) {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen accept-eof: %v", err)
	}
	acceptDone := make(chan struct{})
	var wg sync.WaitGroup
	go func() {
		defer close(acceptDone)
		for {
			c, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			wg.Add(1)
			go func(conn net.Conn) {
				defer wg.Done()
				_ = conn.Close()
			}(c)
		}
	}()
	return ln.Addr().String(), func() {
		_ = ln.Close()
		<-acceptDone
		wg.Wait()
	}
}

// TestLoop5_Blocking19_ParentCtxIncompleteFailsClosedAcrossNonPrivateAndPackAll
// reproduces Blocking #19a and #19b:
//  1. Under --pack hardening, parent context deadline/cancellation MUST emit
//     LATIS-HARD-004 (exposure-probe-incomplete, needs_validation, error)
//     for ALL targets regardless of declared exposure (public/private/unknown),
//     vantage (external/internal), or layer (transport/http-acl), including when
//     TCP connected and parent ctx interrupted TLS/cleartext verification.
//  2. Under --pack all, discovered Nginx DeclaredCleartext=true public targets
//     interrupted by a parent ctx deadline MUST NOT silently return 0 findings:
//     both LATIS-TLS-001 probe-error and LATIS-HARD-004 exposure-probe-incomplete fire.
func TestLoop5_Blocking19_ParentCtxIncompleteFailsClosedAcrossNonPrivateAndPackAll(t *testing.T) {
	t.Parallel()
	hardPol, err := policy.Default("")
	if err != nil {
		t.Fatal(err)
	}
	hardPol.Pack = model.PackHardening

	allPol, err := policy.Default("")
	if err != nil {
		t.Fatal(err)
	}
	allPol.Pack = model.PackAll

	t.Run("19a_pack_hardening_public_cleartext_behind_silent_listener_emits_incomplete", func(t *testing.T) {
		silentAddr, stopSilent := startSilentTCPListener(t)
		defer stopSilent()

		plainSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		defer plainSrv.Close()

		silentTarget := probe.Target{Kind: probe.TargetTLS, Addr: silentAddr}
		plainTarget := probe.Target{Kind: probe.TargetTLS, Addr: plainSrv.Listener.Addr().String()}

		discovered := []probe.DiscoveredTarget{
			{
				Target:            plainTarget,
				SourceFile:        "nginx/public-http.conf",
				SourceKind:        "nginx",
				Line:              8,
				DeclaredExposure:  model.ExposurePublic,
				ExposureLayer:     probe.ExposureLayerTransport,
				DeclaredCleartext: true,
			},
		}

		ctx, cancel := context.WithTimeout(t.Context(), 250*time.Millisecond)
		defer cancel()

		rep, runErr := probe.Run(ctx, []probe.Target{silentTarget, plainTarget}, probe.Options{
			Name:        "loop5-19a-hardening",
			Timeout:     5 * time.Second,
			Concurrency: 1,
			Vantage:     probe.VantageExternal,
			Discovered:  discovered,
		}, hardPol)
		if runErr != nil {
			t.Fatalf("probe.Run: %v", runErr)
		}
		if invErr := rep.Scan.ValidateInvariants(); invErr != nil {
			t.Fatalf("ScanResult violated invariants: %v", invErr)
		}

		wantSilentFP := policy.Fingerprint(policy.RuleHardeningExposureDrift, silentTarget.CanonicalKey(), "exposure-probe-incomplete")
		wantPlainFP := policy.Fingerprint(policy.RuleHardeningExposureDrift, plainTarget.CanonicalKey(), "exposure-probe-incomplete")
		gotByFP := make(map[model.Fingerprint]model.Finding, len(rep.Scan.ActiveFindings))
		for _, f := range rep.Scan.ActiveFindings {
			gotByFP[f.Fingerprint] = f
		}

		for _, tc := range []struct {
			name     string
			fp       model.Fingerprint
			wantFile string
			wantLine int
		}{
			{name: "silent_tcp_connected_interrupted", fp: wantSilentFP, wantFile: silentTarget.CanonicalKey(), wantLine: 1},
			{name: "queued_public_cleartext", fp: wantPlainFP, wantFile: "nginx/public-http.conf", wantLine: 8},
		} {
			f, ok := gotByFP[tc.fp]
			if !ok {
				t.Fatalf("%s: missing exposure-probe-incomplete finding %s; got=%+v", tc.name, tc.fp, rep.Scan.ActiveFindings)
			}
			if f.RuleID != policy.RuleHardeningExposureDrift || f.Severity != model.SeverityError ||
				f.AuditStatus != model.AuditNeedsValidation || f.EvidenceSource != model.EvidenceWire {
				t.Fatalf("%s: unexpected finding attributes: %+v", tc.name, f)
			}
			if f.File != tc.wantFile || f.Line != tc.wantLine {
				t.Fatalf("%s: File:Line = %s:%d, want %s:%d", tc.name, f.File, f.Line, tc.wantFile, tc.wantLine)
			}
		}
	})

	t.Run("19a_canceled_ctx_explicit_internal_vantage_and_http_acl_all_fail_closed", func(t *testing.T) {
		explicitTarget := probe.Target{Kind: probe.TargetTLS, Addr: "127.0.0.1:44443"}
		internalPrivTarget := probe.Target{Kind: probe.TargetTLS, Addr: "127.0.0.1:44444"}
		httpACLTarget := probe.Target{Kind: probe.TargetTLS, Addr: "127.0.0.1:44445"}

		discovered := []probe.DiscoveredTarget{
			{
				Target:           internalPrivTarget,
				SourceFile:       "infra/internal.tf",
				SourceKind:       "terraform",
				Line:             12,
				DeclaredExposure: model.ExposurePrivate,
				ExposureLayer:    probe.ExposureLayerTransport,
			},
			{
				Target:           httpACLTarget,
				SourceFile:       "nginx/acl.conf",
				SourceKind:       "nginx",
				Line:             7,
				DeclaredExposure: model.ExposurePrivate,
				ExposureLayer:    probe.ExposureLayerHTTPACL,
			},
		}

		canceledCtx, cancel := context.WithCancel(t.Context())
		cancel()

		rep, runErr := probe.Run(canceledCtx, []probe.Target{explicitTarget, internalPrivTarget, httpACLTarget}, probe.Options{
			Name:        "loop5-19a-canceled-matrix",
			Timeout:     3 * time.Second,
			Concurrency: 1,
			Vantage:     probe.VantageInternal,
			Discovered:  discovered,
		}, hardPol)
		if runErr != nil {
			t.Fatalf("probe.Run(canceled): %v", runErr)
		}
		if len(rep.Scan.ActiveFindings) != 3 {
			t.Fatalf("expected 3 LATIS-HARD-004 incomplete findings across explicit/internal/http-acl targets, got %d: %+v", len(rep.Scan.ActiveFindings), rep.Scan.ActiveFindings)
		}
		for _, f := range rep.Scan.ActiveFindings {
			if f.RuleID != policy.RuleHardeningExposureDrift || f.Severity != model.SeverityError ||
				f.AuditStatus != model.AuditNeedsValidation || f.EvidenceSource != model.EvidenceWire {
				t.Fatalf("unexpected canceled finding: %+v", f)
			}
		}
	})

	t.Run("19a_cleartext_head_verification_interrupted_by_parent_ctx_marks_incomplete", func(t *testing.T) {
		// Server replies non-HTTP banner on TLS dial (RecordHeaderError -> triggers HEAD follow-up)
		// and holds the second (HEAD) connection open until parent ctx expires.
		ln, listenErr := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
		if listenErr != nil {
			t.Fatalf("listen: %v", listenErr)
		}
		stop := make(chan struct{})
		acceptDone := make(chan struct{})
		var wg sync.WaitGroup
		defer func() {
			close(stop)
			_ = ln.Close()
			<-acceptDone
			wg.Wait()
		}()
		go func() {
			defer close(acceptDone)
			for {
				c, acceptErr := ln.Accept()
				if acceptErr != nil {
					return
				}
				wg.Add(1)
				go func(conn net.Conn) {
					defer wg.Done()
					defer func() { _ = conn.Close() }()
					var buf [64]byte
					n, readErr := conn.Read(buf[:])
					if readErr != nil || n == 0 {
						return
					}
					if bytes.HasPrefix(buf[:n], []byte("HEAD / HTTP/1.0")) {
						<-stop
						return
					}
					_, _ = io.WriteString(conn, "ERROR bad request\r\n")
				}(c)
			}
		}()

		ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
		defer cancel()

		target := probe.Target{Kind: probe.TargetTLS, Addr: ln.Addr().String()}
		rep, runErr := probe.Run(ctx, []probe.Target{target}, probe.Options{
			Name:        "loop5-19a-head-interrupted",
			Timeout:     5 * time.Second,
			Concurrency: 1,
		}, hardPol)
		if runErr != nil {
			t.Fatalf("probe.Run: %v", runErr)
		}
		if len(rep.TLSProbes) != 1 || !rep.TLSProbes[0].TCPConnected || rep.TLSProbes[0].CleartextObserved || !rep.TLSProbes[0].ProbeIncomplete {
			t.Fatalf("expected TCPConnected=true, CleartextObserved=false, ProbeIncomplete=true, got %+v", rep.TLSProbes)
		}
		wantFP := policy.Fingerprint(policy.RuleHardeningExposureDrift, target.CanonicalKey(), "exposure-probe-incomplete")
		if len(rep.Scan.ActiveFindings) != 1 || rep.Scan.ActiveFindings[0].Fingerprint != wantFP {
			t.Fatalf("expected exposure-probe-incomplete finding %s, got %+v", wantFP, rep.Scan.ActiveFindings)
		}
	})

	t.Run("19b_pack_all_discovered_cleartext_port80_deadline_emits_findings", func(t *testing.T) {
		silentAddr, stopSilent := startSilentTCPListener(t)
		defer stopSilent()

		plainSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		defer plainSrv.Close()

		silentTarget := probe.Target{Kind: probe.TargetTLS, Addr: silentAddr}
		plainTarget := probe.Target{Kind: probe.TargetTLS, Addr: plainSrv.Listener.Addr().String()}

		discovered := []probe.DiscoveredTarget{
			{
				Target:            silentTarget,
				SourceFile:        "nginx/site1.conf",
				SourceKind:        "nginx",
				Line:              4,
				DeclaredExposure:  model.ExposurePublic,
				ExposureLayer:     probe.ExposureLayerTransport,
				DeclaredCleartext: true,
			},
			{
				Target:            plainTarget,
				SourceFile:        "nginx/site2.conf",
				SourceKind:        "nginx",
				Line:              4,
				DeclaredExposure:  model.ExposurePublic,
				ExposureLayer:     probe.ExposureLayerTransport,
				DeclaredCleartext: true,
			},
		}

		ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
		defer cancel()

		rep, runErr := probe.Run(ctx, []probe.Target{silentTarget, plainTarget}, probe.Options{
			Name:        "loop5-19b-pack-all",
			Timeout:     5 * time.Second,
			Concurrency: 1,
			Vantage:     probe.VantageExternal,
			Discovered:  discovered,
		}, allPol)
		if runErr != nil {
			t.Fatalf("probe.Run(all): %v", runErr)
		}
		if invErr := rep.Scan.ValidateInvariants(); invErr != nil {
			t.Fatalf("ScanResult violated invariants: %v", invErr)
		}
		if len(rep.Scan.ActiveFindings) == 0 {
			t.Fatal("expected findings under --pack all when parent ctx deadline interrupts DeclaredCleartext targets, got 0")
		}

		var hardIncomplete, pqcProbeErrors int
		for _, f := range rep.Scan.ActiveFindings {
			if f.RuleID == policy.RuleHardeningExposureDrift && f.AuditStatus == model.AuditNeedsValidation && f.Severity == model.SeverityError {
				hardIncomplete++
			}
			if f.RuleID == policy.RuleTLSVersion && f.AuditStatus == model.AuditNeedsValidation && f.Severity == model.SeverityError {
				pqcProbeErrors++
			}
		}
		if hardIncomplete != 2 {
			t.Fatalf("expected 2 LATIS-HARD-004 exposure-probe-incomplete findings, got %d (%+v)", hardIncomplete, rep.Scan.ActiveFindings)
		}
		if pqcProbeErrors != 2 {
			t.Fatalf("expected 2 LATIS-TLS-001 probe-error findings (not suppressed when ProbeIncomplete=true), got %d (%+v)", pqcProbeErrors, rep.Scan.ActiveFindings)
		}
	})
}

// TestLoop5_Blocking20_PrivateJWKSAcceptEOFAndPerTargetTimeout reproduces Blocking #20a and #20b:
//  1. A declared-private JWKS target hitting a TCP accept+EOF listener records
//     TCPConnected=true & DialedRemoteAddr and emits LATIS-HARD-004 shadow-public-exposure.
//  2. A declared-private JWKS target hitting a silent listener with per-target Timeout=200ms
//     under a healthy 10s parent ctx records TCPConnected=true, ProbeIncomplete=false,
//     and emits shadow-public-exposure (NOT exposure-probe-incomplete).
//  3. A firewall-dropped (TCPConnected=false) per-target timeout under a healthy parent ctx
//     does NOT false-positive as exposure-probe-incomplete.
func TestLoop5_Blocking20_PrivateJWKSAcceptEOFAndPerTargetTimeout(t *testing.T) {
	t.Parallel()
	hardPol, err := policy.Default("")
	if err != nil {
		t.Fatal(err)
	}
	hardPol.Pack = model.PackHardening

	t.Run("20a_private_jwks_tcp_accept_eof_emits_shadow_public_exposure", func(t *testing.T) {
		eofAddr, stopEOF := startAcceptEOFListener(t)
		defer stopEOF()

		jwksTarget, parseErr := probe.ParseTarget("jwks://" + eofAddr + "/.well-known/jwks.json")
		if parseErr != nil {
			t.Fatal(parseErr)
		}
		discovered := []probe.DiscoveredTarget{
			{
				Target:           jwksTarget,
				SourceFile:       "mesh/internal-idp.yaml",
				SourceKind:       "jwks",
				Line:             14,
				DeclaredExposure: model.ExposurePrivate,
				ExposureLayer:    probe.ExposureLayerTransport,
			},
		}

		rep, runErr := probe.Run(t.Context(), []probe.Target{jwksTarget}, probe.Options{
			Name:               "loop5-20a-jwks-eof",
			InsecureSkipVerify: true,
			Timeout:            2 * time.Second,
			Concurrency:        1,
			Vantage:            probe.VantageExternal,
			Discovered:         discovered,
		}, hardPol)
		if runErr != nil {
			t.Fatalf("probe.Run: %v", runErr)
		}
		if invErr := rep.Scan.ValidateInvariants(); invErr != nil {
			t.Fatalf("ScanResult violated invariants: %v", invErr)
		}
		if len(rep.JWKSProbes) != 1 {
			t.Fatalf("expected 1 JWKS probe result, got %d", len(rep.JWKSProbes))
		}
		jp := rep.JWKSProbes[0]
		if !jp.TCPConnected {
			t.Fatalf("expected JWKSProbeResult.TCPConnected=true on accept+EOF listener, got %+v", jp)
		}
		if jp.DialedRemoteAddr != eofAddr {
			t.Fatalf("JWKSProbeResult.DialedRemoteAddr = %q, want %q", jp.DialedRemoteAddr, eofAddr)
		}
		if jp.ProbeIncomplete {
			t.Fatalf("expected JWKSProbeResult.ProbeIncomplete=false under healthy ctx, got %+v", jp)
		}

		wantFP := policy.Fingerprint(policy.RuleHardeningExposureDrift, jwksTarget.CanonicalKey(), "shadow-public-exposure")
		if len(rep.Scan.ActiveFindings) != 1 || rep.Scan.ActiveFindings[0].Fingerprint != wantFP {
			t.Fatalf("expected 1 shadow-public-exposure finding (%s), got %+v", wantFP, rep.Scan.ActiveFindings)
		}
		f := rep.Scan.ActiveFindings[0]
		if f.RuleID != policy.RuleHardeningExposureDrift || f.Severity != model.SeverityError ||
			f.File != "mesh/internal-idp.yaml" || f.Line != 14 {
			t.Fatalf("unexpected shadow-public finding: %+v", f)
		}
	})

	t.Run("20b_private_jwks_silent_per_target_timeout_healthy_parent_ctx_emits_shadow_public_not_incomplete", func(t *testing.T) {
		silentAddr, stopSilent := startSilentTCPListener(t)
		defer stopSilent()

		jwksTarget, parseErr := probe.ParseTarget("jwks://" + silentAddr + "/.well-known/jwks.json")
		if parseErr != nil {
			t.Fatal(parseErr)
		}
		discovered := []probe.DiscoveredTarget{
			{
				Target:           jwksTarget,
				SourceFile:       "mesh/silent-idp.yaml",
				SourceKind:       "jwks",
				Line:             21,
				DeclaredExposure: model.ExposurePrivate,
				ExposureLayer:    probe.ExposureLayerTransport,
			},
		}

		parentCtx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()

		rep, runErr := probe.Run(parentCtx, []probe.Target{jwksTarget}, probe.Options{
			Name:               "loop5-20b-jwks-per-target-timeout",
			InsecureSkipVerify: true,
			Timeout:            200 * time.Millisecond,
			Concurrency:        1,
			Vantage:            probe.VantageExternal,
			Discovered:         discovered,
		}, hardPol)
		if runErr != nil {
			t.Fatalf("probe.Run: %v", runErr)
		}
		if invErr := rep.Scan.ValidateInvariants(); invErr != nil {
			t.Fatalf("ScanResult violated invariants: %v", invErr)
		}
		if len(rep.JWKSProbes) != 1 {
			t.Fatalf("expected 1 JWKS probe result, got %d", len(rep.JWKSProbes))
		}
		jp := rep.JWKSProbes[0]
		if !jp.TCPConnected || jp.DialedRemoteAddr != silentAddr {
			t.Fatalf("expected TCPConnected=true and DialedRemoteAddr=%q, got %+v", silentAddr, jp)
		}
		if jp.ProbeIncomplete {
			t.Fatalf("per-target Client.Timeout under healthy 10s parent ctx must NOT set ProbeIncomplete=true: %+v", jp)
		}

		wantShadowFP := policy.Fingerprint(policy.RuleHardeningExposureDrift, jwksTarget.CanonicalKey(), "shadow-public-exposure")
		incompleteFP := policy.Fingerprint(policy.RuleHardeningExposureDrift, jwksTarget.CanonicalKey(), "exposure-probe-incomplete")
		if len(rep.Scan.ActiveFindings) != 1 {
			t.Fatalf("expected exactly 1 finding (shadow-public-exposure), got %d: %+v", len(rep.Scan.ActiveFindings), rep.Scan.ActiveFindings)
		}
		if rep.Scan.ActiveFindings[0].Fingerprint == incompleteFP {
			t.Fatalf("misattributed per-target timeout as exposure-probe-incomplete: %+v", rep.Scan.ActiveFindings[0])
		}
		if rep.Scan.ActiveFindings[0].Fingerprint != wantShadowFP {
			t.Fatalf("Fingerprint = %s, want shadow-public-exposure %s (%+v)", rep.Scan.ActiveFindings[0].Fingerprint, wantShadowFP, rep.Scan.ActiveFindings[0])
		}
	})

	t.Run("20b_firewall_dropped_per_target_client_timeout_does_not_false_positive_incomplete", func(t *testing.T) {
		jwksTarget := probe.Target{Kind: probe.TargetJWKS, Addr: "idp.internal:443/.well-known/jwks.json"}
		discovered := []probe.DiscoveredTarget{
			{
				Target:           jwksTarget,
				SourceFile:       "mesh/firewall-drop.yaml",
				SourceKind:       "jwks",
				Line:             9,
				DeclaredExposure: model.ExposurePrivate,
				ExposureLayer:    probe.ExposureLayerTransport,
			},
		}
		results := []probe.Result{
			{
				Target:          jwksTarget,
				Reachable:       false,
				TCPConnected:    false,
				ProbeIncomplete: false,
				ProbeError:      `Get "https://idp.internal:443/.well-known/jwks.json": context deadline exceeded (Client.Timeout exceeded while awaiting headers)`,
				Vantage:         probe.VantageExternal,
				JWKS: &probe.JWKSProbeResult{
					Target:          jwksTarget.String(),
					URL:             "https://idp.internal:443/.well-known/jwks.json",
					TCPConnected:    false,
					ProbeIncomplete: false,
					Error:           `Get "https://idp.internal:443/.well-known/jwks.json": context deadline exceeded (Client.Timeout exceeded while awaiting headers)`,
				},
			},
		}
		findings := probe.DiffExposure(discovered, results, hardPol)
		if len(findings) != 0 {
			t.Fatalf("expected 0 findings for firewall-dropped per-target timeout under healthy parent ctx, got %+v", findings)
		}
	})

	t.Run("20_jwks_dialed_private_ip_downgrades_audit_status", func(t *testing.T) {
		jwksTarget := probe.Target{Kind: probe.TargetJWKS, Addr: "idp.internal:443/.well-known/jwks.json"}
		discovered := []probe.DiscoveredTarget{
			{
				Target:           jwksTarget,
				SourceFile:       "mesh/internal-jwks.yaml",
				SourceKind:       "jwks",
				Line:             11,
				DeclaredExposure: model.ExposurePrivate,
				ExposureLayer:    probe.ExposureLayerTransport,
			},
		}
		results := []probe.Result{
			{
				Target:           jwksTarget,
				Reachable:        false,
				TCPConnected:     true,
				DialedRemoteAddr: "10.20.30.40:443",
				Vantage:          probe.VantageExternal,
				JWKS: &probe.JWKSProbeResult{
					Target:           jwksTarget.String(),
					URL:              "https://idp.internal:443/.well-known/jwks.json",
					TCPConnected:     true,
					DialedRemoteAddr: "10.20.30.40:443",
					Error:            "EOF",
				},
			},
		}
		findings := probe.DiffExposure(discovered, results, hardPol)
		if len(findings) != 1 || findings[0].AuditStatus != model.AuditNeedsValidation {
			t.Fatalf("expected 1 needs_validation finding for RFC1918 dialed JWKS IP, got %+v", findings)
		}
	})
}

// TestLoop5_Nit4_SSRFHostDenylistAndDiscoveryTargetCap verifies:
//  1. Non-canonical IPv4 notations (hex, octal, integer, shortened), cloud metadata
//     hostnames, 0.0.0.0/8, AWS IPv6 metadata/DNS (fd00:ec2::253/254), NAT64, SIIT,
//     IPv4-compatible IPv6, and 6to4 embedding denied IPv4s are all rejected by discovery.
//  2. Discovery caps total returned targets deterministically at 1024 in sorted order.
func TestLoop5_Nit4_SSRFHostDenylistAndDiscoveryTargetCap(t *testing.T) {
	t.Parallel()
	t.Run("ssrf_denylist_rejects_obfuscated_and_metadata_hosts", func(t *testing.T) {
		root := t.TempDir()

		deniedHosts := []string{
			// Non-canonical IPv4 notations
			"0xa9fea9fe",
			"0x7f000001",
			"0251.0376.0251.0376",
			"2852039166",
			"169.254.43518",
			"127.1",
			"0x7f.0.0.1",
			"169.254.0xa9fe",
			// Cloud metadata hostnames
			"metadata",
			"instance-data",
			"instance-data.ec2.internal",
			"instance-data.us-east-1.ec2.internal",
			"metadata.ec2.internal",
			"metadata.google.internal",
			"metadata.goog",
			"metadata.azure.com",
			"metadata.azure.internal",
			// Denied IPv4 / IPv6 / translation prefixes
			"0.0.0.1",
			"0.0.0.0",
			"fd00:ec2::253",
			"fd00:ec2::254",
			"64:ff9b::169.254.169.254",
			"64:ff9b::127.0.0.1",
			"::ffff:0:169.254.169.254",
			"::ffff:0:127.0.0.1",
			"::169.254.169.254",
			"2002:a9fe:a9fe::1",
			"2002:7f00:0001::1",
		}

		var nginxHosts strings.Builder
		for _, h := range deniedHosts {
			nginxHosts.WriteString(" ")
			nginxHosts.WriteString(h)
		}
		nginxHosts.WriteString(" safe-public.example.com 203.0.113.55 10.20.30.40 app.ec2.internal")

		writeDiscoverFixture(t, root, "nginx/ssrf.conf", fmt.Sprintf(`
http {
  server {
    listen 443 ssl;
    server_name%s;
  }
}
`, nginxHosts.String()))

		writeDiscoverFixture(t, root, "mesh/jwks-ssrf.yaml", `
apiVersion: security.istio.io/v1
kind: RequestAuthentication
metadata:
  name: ssrf-jwks
spec:
  jwtRules:
    - jwksUri: https://0xa9fea9fe/jwks.json
    - jwksUri: https://metadata/computeMetadata/v1/
    - jwksUri: https://instance-data.ec2.internal/latest/meta-data
    - jwksUri: https://metadata.azure.com/metadata/instance
    - jwksUri: https://0.0.0.1/jwks.json
    - jwksUri: https://[fd00:ec2::253]/jwks.json
    - jwksUri: https://[64:ff9b::169.254.169.254]/jwks.json
    - jwksUri: https://[::ffff:0:169.254.169.254]/jwks.json
    - jwksUri: https://[2002:a9fe:a9fe::1]/jwks.json
    - jwksUri: https://idp-safe.example.com/jwks.json
`)

		got, err := probe.Discover(root)
		if err != nil {
			t.Fatalf("Discover: %v", err)
		}

		gotSet := make(map[string]bool, len(got))
		for _, dt := range got {
			gotSet[dt.Target.String()] = true
		}

		wantOnly := map[string]bool{
			"tls://safe-public.example.com:443":         true,
			"tls://203.0.113.55:443":                    true,
			"tls://10.20.30.40:443":                     true,
			"tls://app.ec2.internal:443":                true,
			"jwks://idp-safe.example.com:443/jwks.json": true,
		}
		if len(gotSet) != len(wantOnly) {
			t.Fatalf("expected only safe targets %v, got %v", wantOnly, gotSet)
		}
		for want := range wantOnly {
			if !gotSet[want] {
				t.Fatalf("missing expected safe target %s in %v", want, gotSet)
			}
		}
	})

	t.Run("discovery_caps_targets_deterministically_at_1024", func(t *testing.T) {
		root := t.TempDir()

		var b strings.Builder
		b.WriteString("http {\n  server {\n    listen 443 ssl;\n    server_name")
		// Emit 1500 hosts in reverse order so sorting before capping is exercised.
		for i := 1499; i >= 0; i-- {
			fmt.Fprintf(&b, " host-%04d.example.com", i)
		}
		b.WriteString(";\n  }\n}\n")
		writeDiscoverFixture(t, root, "nginx/many.conf", b.String())

		got, err := probe.Discover(root)
		if err != nil {
			t.Fatalf("Discover: %v", err)
		}
		if len(got) != 1024 {
			t.Fatalf("expected discovered target cap of 1024, got %d", len(got))
		}
		if got[0].Target.String() != "tls://host-0000.example.com:443" {
			t.Fatalf("first capped target = %s, want tls://host-0000.example.com:443", got[0].Target.String())
		}
		if got[len(got)-1].Target.String() != "tls://host-1023.example.com:443" {
			t.Fatalf("last capped target = %s, want tls://host-1023.example.com:443", got[len(got)-1].Target.String())
		}
	})
}

// TestLoop5_Nit14_RealErrorNotOverwrittenByParentCtx verifies that verify.ProbeTLSWithOptions
// preserves real non-context errors (connection refused / cert error) without marking
// ProbeIncomplete when parent ctx is healthy or errors are non-context.
func TestLoop5_Nit14_RealErrorNotOverwrittenByParentCtx(t *testing.T) {
	t.Parallel()
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedAddr := ln.Addr().String()
	_ = ln.Close()

	res := verify.ProbeTLSWithOptions(t.Context(), closedAddr, verify.ProbeTLSOptions{
		Timeout:                2 * time.Second,
		CheckCleartextFallback: true,
	})
	if res.Error == "" {
		t.Fatalf("expected dial error on closed port, got %+v", res)
	}
	if res.ProbeIncomplete {
		t.Fatalf("closed port dial failure must not set ProbeIncomplete=true: %+v", res)
	}
}
