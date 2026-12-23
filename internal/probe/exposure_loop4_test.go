package probe_test

import (
	"bytes"
	"context"
	"io"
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

// TestLoop4_B8_DeadlineExpiryFailsClosedForPrivateTargets reproduces B8 #1:
// with Concurrency=1, a 300ms context deadline, and a silent stalled listener
// ahead of a declared-private TLS endpoint, probe.Run under --pack hardening
// must emit LATIS-HARD-004 (needs_validation, severity=error) instead of
// silently succeeding with drift=0.
func TestLoop4_B8_DeadlineExpiryFailsClosedForPrivateTargets(t *testing.T) {
	t.Parallel()
	// Target 0: silent TCP listener that accepts and holds connections open past the deadline.
	silentLn, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen silent: %v", err)
	}
	stopSilent := make(chan struct{})
	var acceptWG sync.WaitGroup
	defer func() {
		close(stopSilent)
		_ = silentLn.Close()
		acceptWG.Wait()
	}()
	go func() {
		for {
			c, acceptErr := silentLn.Accept()
			if acceptErr != nil {
				return
			}
			acceptWG.Add(1)
			go func(conn net.Conn) {
				defer acceptWG.Done()
				defer func() { _ = conn.Close() }()
				<-stopSilent
			}(c)
		}
	}()

	// Target 1: live declared-private TLS endpoint queued behind the silent listener.
	privSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer privSrv.Close()

	silentTarget := probe.Target{Kind: probe.TargetTLS, Addr: silentLn.Addr().String()}
	privTarget := probe.Target{Kind: probe.TargetTLS, Addr: privSrv.Listener.Addr().String()}

	discovered := []probe.DiscoveredTarget{
		{
			Target:           privTarget,
			SourceFile:       "infra/internal-alb.tf",
			SourceKind:       "terraform",
			Line:             42,
			DeclaredExposure: model.ExposurePrivate,
			ExposureLayer:    probe.ExposureLayerTransport,
		},
	}

	hardPol, err := policy.Default("")
	if err != nil {
		t.Fatal(err)
	}
	hardPol.Pack = model.PackHardening

	ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
	defer cancel()

	rep, err := probe.Run(ctx, []probe.Target{silentTarget, privTarget}, probe.Options{
		Name:               "loop4-b8-deadline",
		InsecureSkipVerify: true,
		Timeout:            5 * time.Second,
		Concurrency:        1,
		Vantage:            probe.VantageExternal,
		Discovered:         discovered,
	}, hardPol)
	if err != nil {
		t.Fatalf("probe.Run: %v", err)
	}
	if invErr := rep.Scan.ValidateInvariants(); invErr != nil {
		t.Fatalf("ScanResult violated invariants: %v", invErr)
	}

	var hard004 []model.Finding
	for _, f := range rep.Scan.ActiveFindings {
		if f.RuleID == policy.RuleHardeningExposureDrift {
			hard004 = append(hard004, f)
		}
	}
	if len(hard004) != 2 {
		t.Fatalf("expected 2 LATIS-HARD-004 findings (interrupted silent target + queued private target), got %d: %+v", len(hard004), rep.Scan.ActiveFindings)
	}
	var privFinding *model.Finding
	for i := range hard004 {
		f := hard004[i]
		if f.Severity != model.SeverityError {
			t.Fatalf("Severity = %s, want %s", f.Severity, model.SeverityError)
		}
		if f.AuditStatus != model.AuditNeedsValidation {
			t.Fatalf("AuditStatus = %s, want %s", f.AuditStatus, model.AuditNeedsValidation)
		}
		if f.EvidenceSource != model.EvidenceWire {
			t.Fatalf("EvidenceSource = %s, want %s", f.EvidenceSource, model.EvidenceWire)
		}
		if !strings.Contains(strings.ToLower(f.Message), "deadline") && !strings.Contains(strings.ToLower(f.Message), "cancel") {
			t.Fatalf("expected finding message to explain deadline/cancellation, got %q", f.Message)
		}
		if f.File == "infra/internal-alb.tf" && f.Line == 42 {
			privFinding = &hard004[i]
		}
	}
	if privFinding == nil {
		t.Fatalf("expected LATIS-HARD-004 finding for infra/internal-alb.tf:42, got %+v", hard004)
	}

	// Also verify context cancellation (not just deadline exceeded) fails closed.
	cancelCtx, cancelNow := context.WithCancel(t.Context())
	cancelNow()
	repCanceled, err := probe.Run(cancelCtx, []probe.Target{privTarget}, probe.Options{
		Name:               "loop4-b8-canceled",
		InsecureSkipVerify: true,
		Timeout:            5 * time.Second,
		Concurrency:        1,
		Vantage:            probe.VantageExternal,
		Discovered:         discovered,
	}, hardPol)
	if err != nil {
		t.Fatalf("probe.Run(canceled): %v", err)
	}
	if len(repCanceled.Scan.ActiveFindings) != 1 {
		t.Fatalf("expected 1 LATIS-HARD-004 finding for canceled private target, got %+v", repCanceled.Scan.ActiveFindings)
	}
	cf := repCanceled.Scan.ActiveFindings[0]
	if cf.RuleID != policy.RuleHardeningExposureDrift || cf.Severity != model.SeverityError || cf.AuditStatus != model.AuditNeedsValidation {
		t.Fatalf("unexpected canceled-probe finding: %+v", cf)
	}
}

// TestLoop4_B8_PrivateSelfSignedTLSWithoutInsecureTriggersDrift reproduces B8 #2:
// a declared-private TLS listener with a self-signed/private-CA certificate probed
// WITHOUT --insecure completes TCP and MUST trigger LATIS-HARD-004 shadow-public drift.
func TestLoop4_B8_PrivateSelfSignedTLSWithoutInsecureTriggersDrift(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	target := probe.Target{Kind: probe.TargetTLS, Addr: srv.Listener.Addr().String()}
	discovered := []probe.DiscoveredTarget{
		{
			Target:           target,
			SourceFile:       "infra/private-ca-alb.tf",
			SourceKind:       "terraform",
			Line:             19,
			DeclaredExposure: model.ExposurePrivate,
			ExposureLayer:    probe.ExposureLayerTransport,
		},
	}

	hardPol, err := policy.Default("")
	if err != nil {
		t.Fatal(err)
	}
	hardPol.Pack = model.PackHardening

	rep, err := probe.Run(ctx, []probe.Target{target}, probe.Options{
		Name:               "loop4-b8-self-signed",
		InsecureSkipVerify: false,
		Timeout:            3 * time.Second,
		Concurrency:        1,
		Vantage:            probe.VantageExternal,
		Discovered:         discovered,
	}, hardPol)
	if err != nil {
		t.Fatalf("probe.Run: %v", err)
	}
	if invErr := rep.Scan.ValidateInvariants(); invErr != nil {
		t.Fatalf("ScanResult violated invariants: %v", invErr)
	}

	if len(rep.TLSProbes) != 1 {
		t.Fatalf("expected 1 TLS probe result, got %d", len(rep.TLSProbes))
	}
	tp := rep.TLSProbes[0]
	if tp.Error == "" {
		t.Fatalf("expected certificate verification error when InsecureSkipVerify=false, got %+v", tp)
	}
	if !tp.TCPConnected {
		t.Fatalf("expected TCPConnected=true on TLS cert verify failure, got %+v", tp)
	}
	if tp.DialedRemoteAddr != srv.Listener.Addr().String() {
		t.Fatalf("DialedRemoteAddr = %q, want %q", tp.DialedRemoteAddr, srv.Listener.Addr().String())
	}
	if tp.CleartextObserved {
		t.Fatalf("expected CleartextObserved=false on self-signed TLS server, got %+v", tp)
	}

	if len(rep.Scan.ActiveFindings) != 1 {
		t.Fatalf("expected 1 LATIS-HARD-004 shadow-public finding, got %d: %+v", len(rep.Scan.ActiveFindings), rep.Scan.ActiveFindings)
	}
	f := rep.Scan.ActiveFindings[0]
	if f.RuleID != policy.RuleHardeningExposureDrift || f.Severity != model.SeverityError {
		t.Fatalf("unexpected finding: %+v", f)
	}
	if f.File != "infra/private-ca-alb.tf" || f.Line != 19 {
		t.Fatalf("File:Line = %s:%d, want infra/private-ca-alb.tf:19", f.File, f.Line)
	}
	wantFP := policy.Fingerprint(policy.RuleHardeningExposureDrift, target.CanonicalKey(), "shadow-public-exposure")
	if f.Fingerprint != wantFP {
		t.Fatalf("Fingerprint = %s, want %s", f.Fingerprint, wantFP)
	}
}

// TestLoop4_Nit10_ProbeRejectsInvalidPack verifies that library callers passing an
// unrecognized Policy.Pack to probe.Run receive an explicit error instead of silently scanning nothing.
func TestLoop4_Nit10_ProbeRejectsInvalidPack(t *testing.T) {
	t.Parallel()
	pol, err := policy.Default("")
	if err != nil {
		t.Fatal(err)
	}
	pol.Pack = model.PackID("invalid-pack")

	_, runErr := probe.Run(t.Context(), []probe.Target{{Kind: probe.TargetTLS, Addr: "127.0.0.1:443"}}, probe.Options{}, pol)
	if runErr == nil {
		t.Fatal("expected probe.Run to reject invalid Policy.Pack")
	}
	if !strings.Contains(runErr.Error(), "invalid probe pack") {
		t.Fatalf("unexpected error for invalid pack: %v", runErr)
	}
}

// TestLoop4_Nit11_PrivateSpaceDialedIPDowngradesExternalAuditStatus verifies that when
// a declared-private target dials an RFC1918, ULA, CGNAT, or link-local address under
// VantageExternal, DiffExposure downgrades AuditStatus from confirmed to needs_validation
// instead of falsely asserting confirmed public-internet exposure.
func TestLoop4_Nit11_PrivateSpaceDialedIPDowngradesExternalAuditStatus(t *testing.T) {
	t.Parallel()
	hardPol, err := policy.Default("")
	if err != nil {
		t.Fatal(err)
	}
	hardPol.Pack = model.PackHardening

	cases := []struct {
		name             string
		targetAddr       string
		dialedRemoteAddr string
		wantStatus       model.AuditStatus
	}{
		{
			name:             "rfc1918_10_dialed_ip",
			targetAddr:       "internal.example.com:443",
			dialedRemoteAddr: "10.20.30.40:443",
			wantStatus:       model.AuditNeedsValidation,
		},
		{
			name:             "rfc1918_172_dialed_ip",
			targetAddr:       "internal.example.com:443",
			dialedRemoteAddr: "172.16.5.10:443",
			wantStatus:       model.AuditNeedsValidation,
		},
		{
			name:             "rfc1918_192_168_dialed_ip",
			targetAddr:       "internal.example.com:443",
			dialedRemoteAddr: "192.168.1.50:443",
			wantStatus:       model.AuditNeedsValidation,
		},
		{
			name:             "cgnat_100_64_dialed_ip",
			targetAddr:       "internal.example.com:443",
			dialedRemoteAddr: "100.64.10.20:443",
			wantStatus:       model.AuditNeedsValidation,
		},
		{
			name:             "ipv6_ula_dialed_ip",
			targetAddr:       "internal.example.com:443",
			dialedRemoteAddr: "[fd12:3456:789a::1]:443",
			wantStatus:       model.AuditNeedsValidation,
		},
		{
			name:             "ipv6_link_local_dialed_ip",
			targetAddr:       "internal.example.com:443",
			dialedRemoteAddr: "[fe80::1]:443",
			wantStatus:       model.AuditNeedsValidation,
		},
		{
			name:             "rfc1918_target_literal_without_dialed_remote_addr",
			targetAddr:       "10.0.1.5:443",
			dialedRemoteAddr: "",
			wantStatus:       model.AuditNeedsValidation,
		},
		{
			name:             "public_dialed_ip_remains_confirmed",
			targetAddr:       "internal.example.com:443",
			dialedRemoteAddr: "203.0.113.25:443",
			wantStatus:       model.AuditConfirmed,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			target := probe.Target{Kind: probe.TargetTLS, Addr: tc.targetAddr}
			discovered := []probe.DiscoveredTarget{
				{
					Target:           target,
					SourceFile:       "infra/alb.tf",
					SourceKind:       "terraform",
					Line:             14,
					DeclaredExposure: model.ExposurePrivate,
					ExposureLayer:    probe.ExposureLayerTransport,
				},
			}
			results := []probe.Result{
				{
					Target:           target,
					Reachable:        true,
					TCPConnected:     true,
					DialedRemoteAddr: tc.dialedRemoteAddr,
					Vantage:          probe.VantageExternal,
					TLS: &verify.TLSProbeResult{
						Target:           tc.targetAddr,
						TCPConnected:     true,
						DialedRemoteAddr: tc.dialedRemoteAddr,
						TLSVersion:       "TLS 1.3",
					},
				},
			}

			findings := probe.DiffExposure(discovered, results, hardPol)
			if len(findings) != 1 {
				t.Fatalf("expected 1 finding, got %d: %+v", len(findings), findings)
			}
			f := findings[0]
			if invErr := f.ValidateInvariants(); invErr != nil {
				t.Fatalf("finding violated invariants: %v", invErr)
			}
			if f.AuditStatus != tc.wantStatus {
				t.Fatalf("AuditStatus = %s, want %s (msg=%q)", f.AuditStatus, tc.wantStatus, f.Message)
			}
			if tc.wantStatus == model.AuditNeedsValidation && !strings.Contains(f.Message, "private IP space") {
				t.Fatalf("expected message to mention private IP space, got %q", f.Message)
			}
		})
	}
}

// TestLoop4_Nit12_PackPQCDoesNotIssueCleartextFollowUp reproduces Nit 12:
// under --pack pqc, a failed TLS handshake MUST NOT open a second TCP connection
// or send a cleartext HTTP HEAD / probe. Under --pack hardening, it MUST.
func TestLoop4_Nit12_PackPQCDoesNotIssueCleartextFollowUp(t *testing.T) {
	t.Parallel()
	startBannerServer := func(t *testing.T) (addr string, connCount *atomic.Int32, sawHEAD *atomic.Bool, cleanup func()) {
		t.Helper()
		ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		var conns atomic.Int32
		var head atomic.Bool
		var wg sync.WaitGroup
		go func() {
			for {
				c, acceptErr := ln.Accept()
				if acceptErr != nil {
					return
				}
				conns.Add(1)
				wg.Add(1)
				go func(conn net.Conn) {
					defer wg.Done()
					defer func() { _ = conn.Close() }()
					_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
					var buf [128]byte
					n, readErr := conn.Read(buf[:])
					if readErr != nil || n == 0 {
						return
					}
					if bytes.HasPrefix(buf[:n], []byte("HEAD / HTTP/1.0")) {
						head.Store(true)
						_, _ = io.WriteString(conn, "HTTP/1.0 200 OK\r\n\r\n")
						return
					}
					// Non-TLS, non-"HTTP/" 5+ byte reply triggers tls.RecordHeaderError,
					// which triggers a follow-up TCP HEAD probe ONLY if CheckCleartextFallback is true.
					_, _ = io.WriteString(conn, "ERROR bad request\r\n")
				}(c)
			}
		}()
		return ln.Addr().String(), &conns, &head, func() {
			_ = ln.Close()
			wg.Wait()
		}
	}

	t.Run("pack_pqc_performs_single_tls_dial_with_no_http_head", func(t *testing.T) {
		addr, conns, sawHEAD, cleanup := startBannerServer(t)
		defer cleanup()

		pqcPol, err := policy.Default("")
		if err != nil {
			t.Fatal(err)
		}
		pqcPol.Pack = model.PackPQC

		rep, err := probe.Run(t.Context(), []probe.Target{{Kind: probe.TargetTLS, Addr: addr}}, probe.Options{
			Name:        "nit12-pqc",
			Timeout:     2 * time.Second,
			Concurrency: 1,
		}, pqcPol)
		if err != nil {
			t.Fatalf("probe.Run(pqc): %v", err)
		}
		if got := conns.Load(); got != 1 {
			t.Fatalf("expected exactly 1 TCP connection under PackPQC (no cleartext follow-up), got %d", got)
		}
		if sawHEAD.Load() {
			t.Fatal("PackPQC unexpectedly sent a cleartext HTTP HEAD / follow-up request")
		}
		if len(rep.TLSProbes) != 1 || !rep.TLSProbes[0].TCPConnected || rep.TLSProbes[0].CleartextObserved {
			t.Fatalf("expected TCPConnected=true and CleartextObserved=false under PackPQC, got %+v", rep.TLSProbes)
		}
		if rep.TLSProbes[0].DialedRemoteAddr != addr {
			t.Fatalf("DialedRemoteAddr = %q, want %q", rep.TLSProbes[0].DialedRemoteAddr, addr)
		}
	})

	t.Run("pack_hardening_runs_cleartext_head_followup", func(t *testing.T) {
		addr, conns, sawHEAD, cleanup := startBannerServer(t)
		defer cleanup()

		hardPol, err := policy.Default("")
		if err != nil {
			t.Fatal(err)
		}
		hardPol.Pack = model.PackHardening

		rep, err := probe.Run(t.Context(), []probe.Target{{Kind: probe.TargetTLS, Addr: addr}}, probe.Options{
			Name:        "nit12-hardening",
			Timeout:     2 * time.Second,
			Concurrency: 1,
		}, hardPol)
		if err != nil {
			t.Fatalf("probe.Run(hardening): %v", err)
		}
		if got := conns.Load(); got != 2 {
			t.Fatalf("expected 2 TCP connections under PackHardening (TLS + HEAD verification), got %d", got)
		}
		if !sawHEAD.Load() {
			t.Fatal("expected PackHardening to issue cleartext HTTP HEAD / verification")
		}
		if len(rep.TLSProbes) != 1 || !rep.TLSProbes[0].CleartextObserved {
			t.Fatalf("expected CleartextObserved=true under PackHardening, got %+v", rep.TLSProbes)
		}
		if len(rep.Scan.ActiveFindings) != 1 || rep.Scan.ActiveFindings[0].RuleID != policy.RuleHardeningExposureDrift {
			t.Fatalf("expected 1 LATIS-HARD-004 cleartext finding, got %+v", rep.Scan.ActiveFindings)
		}
	})

	t.Run("verify_ProbeTLSWithOptions_defaults_CheckCleartextFallback_false", func(t *testing.T) {
		addr, conns, sawHEAD, cleanup := startBannerServer(t)
		defer cleanup()

		res := verify.ProbeTLSWithOptions(t.Context(), addr, verify.ProbeTLSOptions{
			Timeout: 2 * time.Second,
		})
		if got := conns.Load(); got != 1 {
			t.Fatalf("expected 1 TCP connection when CheckCleartextFallback is default false, got %d", got)
		}
		if sawHEAD.Load() || res.CleartextObserved {
			t.Fatalf("expected no cleartext follow-up when CheckCleartextFallback=false, got %+v", res)
		}
		if !res.TCPConnected || res.DialedRemoteAddr != addr {
			t.Fatalf("expected TCPConnected=true and DialedRemoteAddr=%q, got %+v", addr, res)
		}
	})

	t.Run("cleartext_followup_preserves_original_host_header", func(t *testing.T) {
		if ips, err := net.DefaultResolver.LookupIP(t.Context(), "ip4", "localhost4"); err != nil || len(ips) == 0 {
			t.Skip("localhost4 not resolvable on this host")
		}
		ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		var gotHost atomic.Value
		var wg sync.WaitGroup
		defer func() {
			_ = ln.Close()
			wg.Wait()
		}()
		go func() {
			for {
				c, acceptErr := ln.Accept()
				if acceptErr != nil {
					return
				}
				wg.Add(1)
				go func(conn net.Conn) {
					defer wg.Done()
					defer func() { _ = conn.Close() }()
					_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
					var buf [512]byte
					n, readErr := conn.Read(buf[:])
					if readErr != nil || n == 0 {
						return
					}
					reqText := string(buf[:n])
					if strings.HasPrefix(reqText, "HEAD / HTTP/1.0") {
						for _, line := range strings.Split(reqText, "\r\n") {
							if strings.HasPrefix(strings.ToLower(line), "host:") {
								gotHost.Store(strings.TrimSpace(line[len("host:"):]))
							}
						}
						_, _ = io.WriteString(conn, "HTTP/1.0 200 OK\r\n\r\n")
						return
					}
					_, _ = io.WriteString(conn, "ERROR bad request\r\n")
				}(c)
			}
		}()

		_, port, err := net.SplitHostPort(ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		res := verify.ProbeTLSWithOptions(t.Context(), net.JoinHostPort("localhost4", port), verify.ProbeTLSOptions{
			Timeout:                2 * time.Second,
			CheckCleartextFallback: true,
		})
		if !res.CleartextObserved {
			t.Fatalf("expected CleartextObserved=true, got %+v", res)
		}
		if res.DialedRemoteAddr != ln.Addr().String() {
			t.Fatalf("DialedRemoteAddr = %q, want %q", res.DialedRemoteAddr, ln.Addr().String())
		}
		if hostHeader, _ := gotHost.Load().(string); hostHeader != "localhost4" {
			t.Fatalf("cleartext follow-up Host header = %q, want %q", hostHeader, "localhost4")
		}
	})
}

// TestLoop4_Nit13_PackAllNoDoubleReportOnDiscoveredCleartextHTTP reproduces Nit 13:
// under --pack all, a discovered cleartext HTTP port-80 listener emits LATIS-HARD-004
// cleartext drift without emitting a bogus PQC LATIS-TLS-001 probe-error, while
// --pack pqc preserves its existing behavior unchanged.
func TestLoop4_Nit13_PackAllNoDoubleReportOnDiscoveredCleartextHTTP(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	// 1. Verify discovery marks plain Nginx HTTP port-80 targets with DeclaredCleartext=true
	// and TLS port-443 targets with DeclaredCleartext=false.
	root := t.TempDir()
	writeDiscoverFixture(t, root, "nginx/site.conf", `
http {
  server {
    listen 80;
    server_name plain80.example.com;
    location / { proxy_pass http://app:3000; }
  }
  server {
    listen 443 ssl;
    server_name secure443.example.com;
    location / { proxy_pass http://app:3000; }
  }
}
`)
	disc, err := (probe.DiscoverOptions{Pack: model.PackAll}).Discover(root)
	if err != nil {
		t.Fatalf("Discover(all): %v", err)
	}
	discByTarget := make(map[string]probe.DiscoveredTarget, len(disc))
	for _, dt := range disc {
		discByTarget[dt.Target.String()] = dt
	}
	if !discByTarget["tls://plain80.example.com:80"].DeclaredCleartext {
		t.Fatalf("expected plain80.example.com:80 to have DeclaredCleartext=true, got %+v", discByTarget["tls://plain80.example.com:80"])
	}
	if discByTarget["tls://secure443.example.com:443"].DeclaredCleartext {
		t.Fatalf("expected secure443.example.com:443 to have DeclaredCleartext=false, got %+v", discByTarget["tls://secure443.example.com:443"])
	}

	// 2. Live plain HTTP server probed as a discovered cleartext target under --pack all.
	plainSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer plainSrv.Close()

	plainTarget := probe.Target{Kind: probe.TargetTLS, Addr: plainSrv.Listener.Addr().String()}
	discovered := []probe.DiscoveredTarget{
		{
			Target:            plainTarget,
			SourceFile:        "nginx/site.conf",
			SourceKind:        "nginx",
			Line:              5,
			DeclaredExposure:  model.ExposurePublic,
			ExposureLayer:     probe.ExposureLayerTransport,
			DeclaredCleartext: true,
		},
	}

	allPol, err := policy.Default("")
	if err != nil {
		t.Fatal(err)
	}
	allPol.Pack = model.PackAll

	repAll, err := probe.Run(ctx, []probe.Target{plainTarget}, probe.Options{
		Name:        "nit13-all",
		Timeout:     3 * time.Second,
		Concurrency: 1,
		Discovered:  discovered,
	}, allPol)
	if err != nil {
		t.Fatalf("probe.Run(all): %v", err)
	}
	if invErr := repAll.Scan.ValidateInvariants(); invErr != nil {
		t.Fatalf("ScanResult violated invariants: %v", invErr)
	}

	hasHard004 := false
	for _, f := range repAll.Scan.ActiveFindings {
		if f.RuleID == policy.RuleHardeningExposureDrift {
			hasHard004 = true
		}
		if f.RuleID == policy.RuleTLSVersion {
			t.Fatalf("unexpected bogus PQC %s probe-error on discovered cleartext HTTP target under PackAll: %+v", policy.RuleTLSVersion, f)
		}
	}
	if !hasHard004 {
		t.Fatalf("expected LATIS-HARD-004 cleartext finding under PackAll, got %+v", repAll.Scan.ActiveFindings)
	}

	// 3. Control: under --pack pqc, probing the same target explicitly still emits LATIS-TLS-001 probe-error.
	pqcPol, err := policy.Default("")
	if err != nil {
		t.Fatal(err)
	}
	pqcPol.Pack = model.PackPQC

	repPQC, err := probe.Run(ctx, []probe.Target{plainTarget}, probe.Options{
		Name:        "nit13-pqc",
		Timeout:     3 * time.Second,
		Concurrency: 1,
	}, pqcPol)
	if err != nil {
		t.Fatalf("probe.Run(pqc): %v", err)
	}
	hasTLS001 := false
	for _, f := range repPQC.Scan.ActiveFindings {
		if f.RuleID == policy.RuleTLSVersion {
			hasTLS001 = true
		}
		if f.RuleID == policy.RuleHardeningExposureDrift {
			t.Fatalf("unexpected LATIS-HARD-004 under PackPQC: %+v", f)
		}
	}
	if !hasTLS001 {
		t.Fatalf("expected PackPQC to retain LATIS-TLS-001 probe-error on plain HTTP target, got %+v", repPQC.Scan.ActiveFindings)
	}
}

// TestLoop4_Nit14_MetadataHostDenylistAndK8sALBControllerScoping verifies:
//  1. Cloud metadata hosts/IPs (metadata.google.internal, metadata.goog, fd00:ec2::254,
//     169.254.169.254, 100.100.100.200) are excluded by probe.Discover across configs.
//  2. K8s Ingress ignores alb.ingress.kubernetes.io/scheme: internal when an explicit
//     non-ALB controller class is declared (nginx, haproxy, traefik, gce, or a same-file
//     IngressClass with a non-ALB spec.controller).
func TestLoop4_Nit14_MetadataHostDenylistAndK8sALBControllerScoping(t *testing.T) {
	t.Parallel()
	t.Run("cloud_metadata_hosts_and_ips_excluded", func(t *testing.T) {
		root := t.TempDir()
		writeDiscoverFixture(t, root, "nginx/imds.conf", `
http {
  server {
    listen 443 ssl;
    server_name metadata.google.internal sub.metadata.google.internal metadata.goog 169.254.169.254 fd00:ec2::254 100.100.100.200 safe-edge.example.com;
  }
}
`)
		writeDiscoverFixture(t, root, "k8s/imds.yaml", `
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: imds-test
spec:
  rules:
    - host: metadata.google.internal
    - host: metadata.goog
    - host: "fd00:ec2::254"
    - host: "fd00:0ec2::0254"
    - host: "169.254.169.254"
    - host: safe-k8s.example.com
`)
		writeDiscoverFixture(t, root, "envoy/imds.yaml", `
static_resources:
  clusters:
    - name: imds_cluster
      transport_socket:
        name: envoy.transport_sockets.tls
      load_assignment:
        endpoints:
          - lb_endpoints:
              - endpoint:
                  address:
                    socket_address: { address: "fd00:ec2::254", port_value: 443 }
              - endpoint:
                  address:
                    socket_address: { address: "metadata.google.internal", port_value: 443 }
              - endpoint:
                  address:
                    socket_address: { address: "safe-envoy.example.com", port_value: 8443 }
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
			"tls://safe-edge.example.com:443":   true,
			"tls://safe-k8s.example.com:443":    true,
			"tls://safe-envoy.example.com:8443": true,
		}
		if len(gotSet) != len(wantOnly) {
			t.Fatalf("expected only non-metadata hosts %v, got %v", wantOnly, gotSet)
		}
		for target := range wantOnly {
			if !gotSet[target] {
				t.Fatalf("missing expected safe target %s in %v", target, gotSet)
			}
		}
	})

	t.Run("k8s_alb_scheme_internal_ignored_on_non_alb_controllers", func(t *testing.T) {
		root := t.TempDir()
		writeDiscoverFixture(t, root, "k8s/alb-scoping.yaml", `
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: nginx-ignores-alb-internal
  annotations:
    alb.ingress.kubernetes.io/scheme: internal
spec:
  ingressClassName: nginx
  rules:
    - host: nginx-dead-alb.example.com
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: haproxy-ignores-alb-internal
  annotations:
    alb.ingress.kubernetes.io/scheme: internal
spec:
  ingressClassName: haproxy
  rules:
    - host: haproxy-dead-alb.example.com
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: traefik-ignores-alb-internal
  annotations:
    alb.ingress.kubernetes.io/scheme: internal
spec:
  ingressClassName: traefik
  rules:
    - host: traefik-dead-alb.example.com
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: gce-ignores-alb-internal
  annotations:
    alb.ingress.kubernetes.io/scheme: internal
spec:
  ingressClassName: gce
  rules:
    - host: gce-dead-alb.example.com
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: legacy-nginx-annotation-ignores-alb-internal
  annotations:
    kubernetes.io/ingress.class: nginx
    alb.ingress.kubernetes.io/scheme: internal
spec:
  rules:
    - host: legacy-nginx-dead-alb.example.com
---
apiVersion: networking.k8s.io/v1
kind: IngressClass
metadata:
  name: custom-non-alb
spec:
  controller: haproxy.org/ingress-controller/haproxy
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: crd-non-alb-ignores-alb-internal
  annotations:
    alb.ingress.kubernetes.io/scheme: internal
spec:
  ingressClassName: custom-non-alb
  rules:
    - host: crd-non-alb-dead-alb.example.com
---
apiVersion: networking.k8s.io/v1
kind: IngressClass
metadata:
  name: custom-alb
spec:
  controller: ingress.k8s.aws/alb
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: crd-alb-honors-alb-internal
  annotations:
    alb.ingress.kubernetes.io/scheme: internal
spec:
  ingressClassName: custom-alb
  rules:
    - host: crd-alb-priv.example.com
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: explicit-alb-class-honors-alb-internal
  annotations:
    alb.ingress.kubernetes.io/scheme: internal
spec:
  ingressClassName: alb
  rules:
    - host: explicit-alb-priv.example.com
`)
		got, err := probe.Discover(root)
		if err != nil {
			t.Fatalf("Discover: %v", err)
		}
		gotExp := make(map[string]model.ExposureClass, len(got))
		for _, dt := range got {
			gotExp[dt.Target.String()] = dt.DeclaredExposure
		}

		want := map[string]model.ExposureClass{
			"tls://nginx-dead-alb.example.com:443":        model.ExposurePublic,
			"tls://haproxy-dead-alb.example.com:443":      model.ExposurePublic,
			"tls://traefik-dead-alb.example.com:443":      model.ExposurePublic,
			"tls://gce-dead-alb.example.com:443":          model.ExposurePublic,
			"tls://legacy-nginx-dead-alb.example.com:443": model.ExposurePublic,
			"tls://crd-non-alb-dead-alb.example.com:443":  model.ExposurePublic,
			"tls://crd-alb-priv.example.com:443":          model.ExposurePrivate,
			"tls://explicit-alb-priv.example.com:443":     model.ExposurePrivate,
		}
		for target, wantExp := range want {
			if gotExp[target] != wantExp {
				t.Errorf("target %s: DeclaredExposure = %q, want %q", target, gotExp[target], wantExp)
			}
		}
	})
}
