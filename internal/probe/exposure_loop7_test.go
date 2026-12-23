package probe_test

import (
	"bytes"
	"context"
	"crypto/elliptic"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"log"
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

func newQuietTLSServer(handler http.Handler) *httptest.Server {
	srv := httptest.NewUnstartedServer(handler)
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	return srv
}

// TestLoop7_Blocking21_JWKSParentCtxFailClosed reproduces Blocking #21:
//  1. Against a context-aware httptest.NewTLSServer waiting on <-r.Context().Done(),
//     100 iterations with a 20ms parent ctx deadline and 30 iterations with a 40ms
//     parent cancel MUST achieve 0/130 fail-open under PackHardening (every run marks
//     ProbeIncomplete=true and emits LATIS-HARD-004 exposure-probe-incomplete).
//  2. Truncated partial JSON bodies and OIDC/JWKS follow-up jwks_uri fetches cut off
//     by parent ctx expiration MUST also mark ProbeIncomplete=true and emit LATIS-HARD-004.
//  3. probe.JWKS with ctx == nil MUST NOT panic.
//  4. Dial/handshake timeout when parent ctx deadline governs (deadlineFromParentCtx)
//     MUST set ProbeIncomplete=true while healthy parent ctx does not false-positive.
func TestLoop7_Blocking21_JWKSParentCtxFailClosed(t *testing.T) {
	t.Parallel()
	hardPol, err := policy.Default("")
	if err != nil {
		t.Fatal(err)
	}
	hardPol.Pack = model.PackHardening

	checkJWKSIncompleteFinding := func(label string, target probe.Target, rep *probe.Report) error {
		if invErr := rep.Scan.ValidateInvariants(); invErr != nil {
			return fmt.Errorf("%s: ScanResult violated invariants: %w", label, invErr)
		}
		if len(rep.JWKSProbes) != 1 {
			return fmt.Errorf("%s: expected 1 JWKS probe result, got %d", label, len(rep.JWKSProbes))
		}
		jp := rep.JWKSProbes[0]
		if !jp.ProbeIncomplete || jp.Error == "" {
			return fmt.Errorf("%s: expected ProbeIncomplete=true and non-empty Error, got %+v", label, jp)
		}
		wantFP := policy.Fingerprint(policy.RuleHardeningExposureDrift, target.CanonicalKey(), "exposure-probe-incomplete")
		found := false
		for _, f := range rep.Scan.ActiveFindings {
			if f.RuleID == policy.RuleHardeningExposureDrift && f.Fingerprint == wantFP &&
				f.Severity == model.SeverityError && f.AuditStatus == model.AuditNeedsValidation &&
				f.EvidenceSource == model.EvidenceWire {
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("%s: fail-open (missing LATIS-HARD-004 exposure-probe-incomplete %s); probe=%+v findings=%+v", label, wantFP, jp, rep.Scan.ActiveFindings)
		}
		return nil
	}
	assertJWKSIncompleteFinding := func(t *testing.T, label string, target probe.Target, rep *probe.Report) {
		t.Helper()
		if err := checkJWKSIncompleteFinding(label, target, rep); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("21a_context_aware_server_100_deadline_and_30_cancel_zero_fail_open", func(t *testing.T) {
		var handlerEntered atomic.Int64
		var cancelOnEntry atomic.Pointer[context.CancelFunc]
		srv := newQuietTLSServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			handlerEntered.Add(1)
			if fn := cancelOnEntry.Load(); fn != nil {
				(*fn)()
			}
			<-r.Context().Done()
		}))
		defer srv.Close()

		hostPort := strings.TrimPrefix(srv.URL, "https://")
		target, parseErr := probe.ParseTarget("jwks://" + hostPort + "/jwks.json")
		if parseErr != nil {
			t.Fatal(parseErr)
		}

		// 100 iterations with 20ms parent deadline against 2s per-target timeout (bounded concurrency).
		const workers = 10
		deadlineCh := make(chan int, 100)
		for iter := range 100 {
			deadlineCh <- iter
		}
		close(deadlineCh)
		var deadlineWG sync.WaitGroup
		deadlineWG.Add(workers)
		for range workers {
			go func() {
				defer deadlineWG.Done()
				for iter := range deadlineCh {
					ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
					rep, runErr := probe.Run(ctx, []probe.Target{target}, probe.Options{
						Name:               "loop7-21-deadline",
						InsecureSkipVerify: true,
						Timeout:            2 * time.Second,
						Concurrency:        1,
						Vantage:            probe.VantageExternal,
					}, hardPol)
					cancel()
					if runErr != nil {
						t.Errorf("deadline iter %d: probe.Run: %v", iter, runErr)
						return
					}
					if err := checkJWKSIncompleteFinding("deadline", target, rep); err != nil {
						t.Errorf("deadline iter %d: %v", iter, err)
						return
					}
				}
			}()
		}
		deadlineWG.Wait()
		if t.Failed() {
			t.FailNow()
		}

		// 30 iterations with 40ms parent cancel against 2s per-target timeout (bounded concurrency).
		cancelCh := make(chan int, 30)
		for iter := range 30 {
			cancelCh <- iter
		}
		close(cancelCh)
		var cancelWG sync.WaitGroup
		cancelWG.Add(workers)
		for range workers {
			go func() {
				defer cancelWG.Done()
				for iter := range cancelCh {
					ctx, cancel := context.WithCancel(t.Context())
					timer := time.AfterFunc(40*time.Millisecond, cancel)
					rep, runErr := probe.Run(ctx, []probe.Target{target}, probe.Options{
						Name:               "loop7-21-cancel",
						InsecureSkipVerify: true,
						Timeout:            2 * time.Second,
						Concurrency:        1,
						Vantage:            probe.VantageExternal,
					}, hardPol)
					timer.Stop()
					cancel()
					if runErr != nil {
						t.Errorf("cancel iter %d: probe.Run: %v", iter, runErr)
						return
					}
					if err := checkJWKSIncompleteFinding("cancel", target, rep); err != nil {
						t.Errorf("cancel iter %d: %v", iter, err)
						return
					}
				}
			}()
		}
		cancelWG.Wait()
		if t.Failed() {
			t.FailNow()
		}

		// Deterministic handler-entry cancel so extreme CPU load cannot starve handler entry.
		for iter := range 5 {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			cancelCopy := cancel
			cancelOnEntry.Store(&cancelCopy)
			rep, runErr := probe.Run(ctx, []probe.Target{target}, probe.Options{
				Name:               "loop7-21-entry-cancel",
				InsecureSkipVerify: true,
				Timeout:            2 * time.Second,
				Concurrency:        1,
				Vantage:            probe.VantageExternal,
			}, hardPol)
			cancelOnEntry.Store(nil)
			cancel()
			if runErr != nil {
				t.Fatalf("entry-cancel iter %d: probe.Run: %v", iter, runErr)
			}
			assertJWKSIncompleteFinding(t, "entry-cancel", target, rep)
		}

		if handlerEntered.Load() < 5 {
			t.Fatalf("expected context-aware HTTP handler to be entered, got %d", handlerEntered.Load())
		}
	})

	t.Run("21b_truncated_partial_json_on_parent_ctx_deadline_emits_incomplete", func(t *testing.T) {
		var handlerEntered atomic.Int64
		flushedCh := make(chan struct{}, 1)
		srv := newQuietTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			handlerEntered.Add(1)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"keys":[`))
			if fl, ok := w.(http.Flusher); ok {
				fl.Flush()
			}
			select {
			case flushedCh <- struct{}{}:
			default:
			}
			<-r.Context().Done()
		}))
		defer srv.Close()

		hostPort := strings.TrimPrefix(srv.URL, "https://")
		target, parseErr := probe.ParseTarget("jwks://" + hostPort + "/truncated.json")
		if parseErr != nil {
			t.Fatal(parseErr)
		}

		for iter := range 10 {
			// Drain any stale signal before starting this iteration.
			select {
			case <-flushedCh:
			default:
			}
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			done := make(chan struct{})
			go func() {
				select {
				case <-flushedCh:
					time.Sleep(5 * time.Millisecond)
					cancel()
				case <-done:
				}
			}()
			rep, runErr := probe.Run(ctx, []probe.Target{target}, probe.Options{
				Name:               "loop7-21-truncated",
				InsecureSkipVerify: true,
				Timeout:            2 * time.Second,
				Concurrency:        1,
				Vantage:            probe.VantageExternal,
			}, hardPol)
			close(done)
			cancel()
			if runErr != nil {
				t.Fatalf("truncated iter %d: probe.Run: %v", iter, runErr)
			}
			assertJWKSIncompleteFinding(t, "truncated", target, rep)
		}
		if handlerEntered.Load() < 10 {
			t.Fatalf("expected truncated-JSON handler to be entered 10 times, got %d", handlerEntered.Load())
		}
	})

	t.Run("21c_oidc_and_jwks_follow_uri_parent_ctx_deadline_emits_incomplete", func(t *testing.T) {
		var srv *httptest.Server
		var slowEntered atomic.Int64
		enteredCh := make(chan struct{}, 1)
		mux := http.NewServeMux()
		mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer":   srv.URL,
				"jwks_uri": srv.URL + "/slow-jwks.json",
			})
		})
		mux.HandleFunc("/slow-jwks.json", func(_ http.ResponseWriter, r *http.Request) {
			slowEntered.Add(1)
			select {
			case enteredCh <- struct{}{}:
			default:
			}
			<-r.Context().Done()
		})
		srv = newQuietTLSServer(mux)
		defer srv.Close()

		hostPort := strings.TrimPrefix(srv.URL, "https://")
		oidcTarget, parseErr := probe.ParseTarget("oidc://" + hostPort)
		if parseErr != nil {
			t.Fatal(parseErr)
		}
		jwksDiscTarget, parseErr := probe.ParseTarget("jwks://" + hostPort + "/.well-known/openid-configuration")
		if parseErr != nil {
			t.Fatal(parseErr)
		}

		for _, tc := range []struct {
			name   string
			target probe.Target
		}{
			{name: "oidc_follow_jwks_uri", target: oidcTarget},
			{name: "jwks_returned_oidc_follow_jwks_uri", target: jwksDiscTarget},
		} {
			select {
			case <-enteredCh:
			default:
			}
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			done := make(chan struct{})
			go func() {
				select {
				case <-enteredCh:
					time.Sleep(5 * time.Millisecond)
					cancel()
				case <-done:
				}
			}()
			rep, runErr := probe.Run(ctx, []probe.Target{tc.target}, probe.Options{
				Name:               "loop7-21-" + tc.name,
				InsecureSkipVerify: true,
				Timeout:            2 * time.Second,
				Concurrency:        1,
				Vantage:            probe.VantageExternal,
			}, hardPol)
			close(done)
			cancel()
			if runErr != nil {
				t.Fatalf("%s: probe.Run: %v", tc.name, runErr)
			}
			assertJWKSIncompleteFinding(t, tc.name, tc.target, rep)
		}
		if slowEntered.Load() < 2 {
			t.Fatalf("expected both follow-up jwks_uri handlers to be entered, got %d", slowEntered.Load())
		}
	})

	t.Run("21d_jwks_nil_ctx_does_not_panic", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"keys": []map[string]any{
					{"kty": "AKP", "kid": "pq-nil-ctx", "use": "sig", "alg": "ML-DSA-65"},
				},
			})
		}))
		defer srv.Close()

		hostPort := strings.TrimPrefix(srv.URL, "https://")
		target, parseErr := probe.ParseTarget("jwks://" + hostPort + "/jwks.json")
		if parseErr != nil {
			t.Fatal(parseErr)
		}

		var nilCtx context.Context
		res := probe.JWKS(nilCtx, target, true, 2*time.Second, hardPol)
		if res.Error != "" || res.ProbeIncomplete || !res.PQCAuthActive {
			t.Fatalf("expected JWKS(nil ctx) to succeed cleanly, got %+v", res)
		}
	})

	t.Run("21e_jwks_dial_and_handshake_timeout_with_parent_deadline_sets_probe_incomplete", func(t *testing.T) {
		silentAddr, stopSilent := startSilentTCPListener(t)
		defer stopSilent()

		target, parseErr := probe.ParseTarget("jwks://" + silentAddr + "/jwks.json")
		if parseErr != nil {
			t.Fatal(parseErr)
		}

		for iter := range 20 {
			ctx, cancel := context.WithTimeout(t.Context(), 25*time.Millisecond)
			rep, runErr := probe.Run(ctx, []probe.Target{target}, probe.Options{
				Name:               "loop7-21-dial-timeout",
				InsecureSkipVerify: true,
				Timeout:            2 * time.Second,
				Concurrency:        1,
				Vantage:            probe.VantageExternal,
			}, hardPol)
			cancel()
			if runErr != nil {
				t.Fatalf("silent iter %d: probe.Run: %v", iter, runErr)
			}
			assertJWKSIncompleteFinding(t, "silent-deadline", target, rep)
		}

		// Control: healthy parent ctx with longer deadline than per-target timeout must NOT mark ProbeIncomplete.
		healthyCtx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		ctrlRes := probe.JWKS(healthyCtx, target, true, 80*time.Millisecond, hardPol)
		if ctrlRes.Error == "" {
			t.Fatalf("expected timeout error against silent listener, got %+v", ctrlRes)
		}
		if ctrlRes.ProbeIncomplete {
			t.Fatalf("expected ProbeIncomplete=false when per-target timeout fires under healthy parent ctx, got %+v", ctrlRes)
		}
	})
}

// TestLoop7_Nit4_SSHBannerBoundedRead reproduces Nit 4:
//   - A malicious SSH server streaming 100KB of 'A' without '\n' MUST fail cleanly with
//     a bounded banner read without hanging or allocating unbounded memory.
//   - A server sending 512 non-newline bytes and stalling MUST fail immediately rather than
//     blocking until the per-target timeout.
//   - Coalesced pre-banner lines + SSH banner + SSH_MSG_KEXINIT written in a single TCP
//     packet MUST still parse cleanly without losing buffered KEXINIT bytes.
func TestLoop7_Nit4_SSHBannerBoundedRead(t *testing.T) {
	t.Parallel()
	t.Run("100kb_stream_without_newline_fails_bounded_and_fast", func(t *testing.T) {
		ln, listenErr := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
		if listenErr != nil {
			t.Fatalf("listen: %v", listenErr)
		}
		payload := bytes.Repeat([]byte("A"), 100*1024)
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
					_, _ = conn.Write(payload)
				}(c)
			}
		}()

		start := time.Now()
		res := probe.SSH(t.Context(), ln.Addr().String(), 2*time.Second)
		elapsed := time.Since(start)

		if elapsed >= 500*time.Millisecond {
			t.Fatalf("bounded SSH banner read took %v (want well under 2s timeout)", elapsed)
		}
		if !res.TCPConnected || res.ProbeIncomplete {
			t.Fatalf("expected TCPConnected=true, ProbeIncomplete=false, got %+v", res)
		}
		if !strings.Contains(res.Error, "exceeded 512 bytes") {
			t.Fatalf("expected banner length bound error, got %+v", res)
		}
	})

	t.Run("512_non_newline_bytes_then_stall_fails_immediately", func(t *testing.T) {
		ln, listenErr := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
		if listenErr != nil {
			t.Fatalf("listen: %v", listenErr)
		}
		stop := make(chan struct{})
		payload := bytes.Repeat([]byte("B"), 512)
		var wg sync.WaitGroup
		defer func() {
			close(stop)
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
					_, _ = conn.Write(payload)
					<-stop
				}(c)
			}
		}()

		start := time.Now()
		res := probe.SSH(t.Context(), ln.Addr().String(), 2*time.Second)
		elapsed := time.Since(start)

		if elapsed >= 500*time.Millisecond {
			t.Fatalf("512 non-newline bytes stalled for %v (want immediate fail)", elapsed)
		}
		if !strings.Contains(res.Error, "exceeded 512 bytes") {
			t.Fatalf("expected banner length bound error, got %+v", res)
		}
	})

	t.Run("coalesced_prebanner_banner_and_kexinit_in_single_write", func(t *testing.T) {
		ln, listenErr := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
		if listenErr != nil {
			t.Fatalf("listen: %v", listenErr)
		}
		var combined bytes.Buffer
		combined.WriteString("Welcome to Latis SSH test\r\n")
		combined.WriteString("Authorized access only\r\n")
		combined.WriteString("SSH-2.0-OpenSSH_10.6\r\n")
		combined.Write(buildKexInitPacket([]string{"mlkem768x25519-sha256"}, []string{"ssh-mldsa44-ed25519"}))
		wireBytes := combined.Bytes()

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
					_, _ = conn.Write(wireBytes)
				}(c)
			}
		}()

		res := probe.SSH(t.Context(), ln.Addr().String(), 2*time.Second)
		if res.Error != "" {
			t.Fatalf("expected coalesced banner + KEXINIT to succeed, got %+v", res)
		}
		if res.Banner != "SSH-2.0-OpenSSH_10.6" || !res.PQCKEXActive || !res.PQCHostKeyActive {
			t.Fatalf("unexpected SSH probe result from coalesced write: %+v", res)
		}
	})
}

// TestLoop7_Nit5_ProbeRunNilCtxAndEmptyTargetAddr reproduces Nit 5:
//   - probe.Run(nil, ...) MUST default nil ctx to context.Background() without panicking.
//   - Empty or whitespace-only Target.Addr MUST fail upfront with an explicit validation error.
func TestLoop7_Nit5_ProbeRunNilCtxAndEmptyTargetAddr(t *testing.T) {
	t.Parallel()
	pol, err := policy.Default("")
	if err != nil {
		t.Fatal(err)
	}

	cert := generateTestCert(t, elliptic.P384(), "nit5-nil-ctx.local")
	ln := startLoopbackTLS(t, t.Context(), cert, []tls.CurveID{tls.X25519MLKEM768})

	t.Run("nil_ctx_does_not_panic", func(t *testing.T) {
		var nilCtx context.Context
		rep, runErr := probe.Run(nilCtx, []probe.Target{{Kind: probe.TargetTLS, Addr: ln.Addr().String()}}, probe.Options{
			Name:               "loop7-nit5-nil-ctx",
			InsecureSkipVerify: true,
			Timeout:            2 * time.Second,
			Concurrency:        1,
		}, pol)
		if runErr != nil {
			t.Fatalf("probe.Run(nilCtx): %v", runErr)
		}
		if rep.TargetsProbed != 1 || rep.Reachable != 1 || len(rep.TLSProbes) != 1 || !rep.TLSProbes[0].PQCKEXActive {
			t.Fatalf("expected live probe to succeed with nil ctx, got %+v", rep)
		}
	})

	t.Run("empty_or_whitespace_target_addr_rejected", func(t *testing.T) {
		cases := []struct {
			name    string
			targets []probe.Target
		}{
			{name: "empty_addr_default_kind", targets: []probe.Target{{Addr: ""}}},
			{name: "spaces_addr_default_kind", targets: []probe.Target{{Addr: "   "}}},
			{name: "whitespace_addr_ssh", targets: []probe.Target{{Kind: probe.TargetSSH, Addr: "\t\n "}}},
			{name: "whitespace_addr_jwks", targets: []probe.Target{{Kind: probe.TargetJWKS, Addr: " "}}},
			{name: "second_target_whitespace", targets: []probe.Target{
				{Kind: probe.TargetTLS, Addr: ln.Addr().String()},
				{Kind: probe.TargetTLS, Addr: "   "},
			}},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				if _, runErr := probe.Run(t.Context(), tc.targets, probe.Options{
					Name:    "loop7-nit5-" + tc.name,
					Timeout: time.Second,
				}, pol); runErr == nil || !strings.Contains(runErr.Error(), "empty probe target address") {
					t.Fatalf("expected explicit empty-address validation error, got %v", runErr)
				}
			})
		}
	})
}

// TestLoop7_Nit6_ProbeTLSHandshakeDeadlineWindowSkew reproduces Nit 6:
//   - verify.ProbeTLSWithOptions with a healthy parent ctx whose deadline is slightly
//     longer than opts.Timeout MUST NOT falsely set ProbeIncomplete=true when the
//     per-target handshake deadline expires first.
//   - Conversely, when parent ctx deadline is shorter than opts.Timeout (or opts.Timeout == 0),
//     ProbeIncomplete MUST be true.
func TestLoop7_Nit6_ProbeTLSHandshakeDeadlineWindowSkew(t *testing.T) {
	t.Parallel()
	silentAddr, stopSilent := startSilentTCPListener(t)
	defer stopSilent()

	t.Run("healthy_parent_ctx_slightly_longer_than_timeout_not_incomplete", func(t *testing.T) {
		for iter := range 5 {
			parentCtx, cancel := context.WithTimeout(t.Context(), 450*time.Millisecond)
			res := verify.ProbeTLSWithOptions(parentCtx, silentAddr, verify.ProbeTLSOptions{
				InsecureSkipVerify:     true,
				Timeout:                150 * time.Millisecond,
				CheckCleartextFallback: false,
			})
			parentErr := parentCtx.Err()
			cancel()

			if parentErr != nil {
				t.Fatalf("iter %d: expected parent ctx to remain healthy after 150ms per-target timeout, got %v", iter, parentErr)
			}
			if !res.TCPConnected || res.Error == "" {
				t.Fatalf("iter %d: expected TCPConnected=true and timeout Error, got %+v", iter, res)
			}
			if res.ProbeIncomplete {
				t.Fatalf("iter %d: false-positive ProbeIncomplete=true when per-target timeout expired before healthy parent ctx: %+v", iter, res)
			}
		}
	})

	t.Run("parent_ctx_shorter_than_timeout_and_zero_timeout_mark_incomplete", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			timeout time.Duration
		}{
			{name: "parent_shorter_than_2s_timeout", timeout: 2 * time.Second},
			{name: "zero_timeout_inherits_parent_deadline", timeout: 0},
		} {
			t.Run(tc.name, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
				res := verify.ProbeTLSWithOptions(ctx, silentAddr, verify.ProbeTLSOptions{
					InsecureSkipVerify:     true,
					Timeout:                tc.timeout,
					CheckCleartextFallback: false,
				})
				cancel()

				if !res.TCPConnected || res.Error == "" || !res.ProbeIncomplete {
					t.Fatalf("%s: expected TCPConnected=true, non-empty Error, ProbeIncomplete=true; got %+v", tc.name, res)
				}
			})
		}
	})
}
