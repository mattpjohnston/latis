package probe_test

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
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

// TestLoop8_Blocking24_CleartextDetectionOnTCPRST reproduces Blocking #24:
// A plaintext HTTP server/proxy that reads the initial 128 bytes of a ~1.5KB hybrid
// ML-KEM TLS ClientHello, rejects the binary TLS record, and closes the socket with
// TCP RST (via SO_LINGER(0) or unread kernel receive buffer, producing *net.OpError
// ECONNRESET/EPIPE with ServerFlightBytes == 0) while answering HTTP/1.1 200 OK to
// HEAD / MUST be detected 20/20 times under -race by both verify.ProbeTLSWithOptions
// (CheckCleartextFallback: true) and end-to-end probe.Run (PackHardening -> LATIS-HARD-004).
func TestLoop8_Blocking24_CleartextDetectionOnTCPRST(t *testing.T) {
	t.Parallel()
	hardPol, err := policy.Default("")
	if err != nil {
		t.Fatal(err)
	}
	hardPol.Pack = model.PackHardening

	pqcPol, err := policy.Default("")
	if err != nil {
		t.Fatal(err)
	}
	pqcPol.Pack = model.PackPQC

	startRSTPlainHTTPServer := func(t *testing.T, forceLingerZero bool, answerHEAD bool) (addr string, headCount *atomic.Int64, cleanup func()) {
		t.Helper()
		ln, listenErr := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
		if listenErr != nil {
			t.Fatalf("listen: %v", listenErr)
		}
		var heads atomic.Int64
		var wg sync.WaitGroup
		go func() {
			for {
				c, acceptErr := ln.Accept()
				if acceptErr != nil {
					return
				}
				wg.Add(1)
				go func(conn net.Conn) {
					defer wg.Done()
					_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
					var buf [128]byte
					n, readErr := conn.Read(buf[:])
					if readErr != nil || n == 0 {
						_ = conn.Close()
						return
					}
					if bytes.HasPrefix(buf[:n], []byte("HEAD /")) {
						heads.Add(1)
						if answerHEAD {
							_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
							_ = conn.Close()
							return
						}
					}
					// Reject binary TLS ClientHello (or non-HTTP follow-up) without draining
					// remaining unread bytes, emitting a kernel TCP RST (ECONNRESET/EPIPE).
					if forceLingerZero {
						if tc, ok := conn.(*net.TCPConn); ok {
							_ = tc.SetLinger(0)
						}
					}
					_ = conn.Close()
				}(c)
			}
		}()
		return ln.Addr().String(), &heads, func() {
			_ = ln.Close()
			wg.Wait()
		}
	}

	for _, variant := range []struct {
		name            string
		forceLingerZero bool
	}{
		{name: "so_linger_zero_rst", forceLingerZero: true},
		{name: "unread_clienthello_close_rst", forceLingerZero: false},
	} {
		t.Run(variant.name+"_20_of_20_verify_and_probe_run", func(t *testing.T) {
			addr, headCount, cleanup := startRSTPlainHTTPServer(t, variant.forceLingerZero, true)
			defer cleanup()

			target := probe.Target{Kind: probe.TargetTLS, Addr: addr}
			wantFP := policy.Fingerprint(policy.RuleHardeningExposureDrift, target.CanonicalKey(), "cleartext-exposure")

			for iter := range 20 {
				res := verify.ProbeTLSWithOptions(t.Context(), addr, verify.ProbeTLSOptions{
					InsecureSkipVerify:     true,
					Timeout:                2 * time.Second,
					CheckCleartextFallback: true,
				})
				if !res.TCPConnected || !res.CleartextObserved || res.ProbeIncomplete || res.Error == "" {
					t.Fatalf("%s verify iter %d: expected TCPConnected=true, CleartextObserved=true, ProbeIncomplete=false, Error!=empty; got %+v",
						variant.name, iter, res)
				}

				rep, runErr := probe.Run(t.Context(), []probe.Target{target}, probe.Options{
					Name:               "loop8-b24-" + variant.name,
					InsecureSkipVerify: true,
					Timeout:            2 * time.Second,
					Concurrency:        1,
					Vantage:            probe.VantageExternal,
				}, hardPol)
				if runErr != nil {
					t.Fatalf("%s probe.Run iter %d: %v", variant.name, iter, runErr)
				}
				if invErr := rep.Scan.ValidateInvariants(); invErr != nil {
					t.Fatalf("%s probe.Run iter %d: ScanResult violated invariants: %v", variant.name, iter, invErr)
				}
				if len(rep.TLSProbes) != 1 || !rep.TLSProbes[0].TCPConnected || !rep.TLSProbes[0].CleartextObserved || rep.TLSProbes[0].ProbeIncomplete {
					t.Fatalf("%s probe.Run iter %d: expected CleartextObserved=true on TCP RST HTTP server, got %+v",
						variant.name, iter, rep.TLSProbes)
				}
				foundHard004 := false
				for _, f := range rep.Scan.ActiveFindings {
					if f.RuleID == policy.RuleHardeningExposureDrift && f.Fingerprint == wantFP &&
						f.Severity == model.SeverityError && f.AuditStatus == model.AuditConfirmed &&
						f.EvidenceSource == model.EvidenceWire {
						foundHard004 = true
						break
					}
				}
				if !foundHard004 {
					t.Fatalf("%s probe.Run iter %d: missing LATIS-HARD-004 cleartext finding %s; findings=%+v",
						variant.name, iter, wantFP, rep.Scan.ActiveFindings)
				}
			}
			if headCount.Load() < 40 {
				t.Fatalf("%s: expected >= 40 HTTP HEAD follow-up probes across 20 verify + 20 probe.Run iterations, got %d",
					variant.name, headCount.Load())
			}
		})
	}

	t.Run("rst_non_http_server_is_not_cleartext", func(t *testing.T) {
		addr, headCount, cleanup := startRSTPlainHTTPServer(t, true, false)
		defer cleanup()

		res := verify.ProbeTLSWithOptions(t.Context(), addr, verify.ProbeTLSOptions{
			Timeout:                2 * time.Second,
			CheckCleartextFallback: true,
		})
		if !res.TCPConnected || res.CleartextObserved || res.ProbeIncomplete || res.Error == "" {
			t.Fatalf("expected TCPConnected=true, CleartextObserved=false, ProbeIncomplete=false on non-HTTP RST peer; got %+v", res)
		}
		if headCount.Load() < 1 {
			t.Fatalf("expected HTTP HEAD follow-up probe to execute after TCP RST, got %d", headCount.Load())
		}
	})

	t.Run("pack_pqc_does_not_probe_cleartext_on_tcp_rst", func(t *testing.T) {
		addr, headCount, cleanup := startRSTPlainHTTPServer(t, true, true)
		defer cleanup()

		rep, runErr := probe.Run(t.Context(), []probe.Target{{Kind: probe.TargetTLS, Addr: addr}}, probe.Options{
			Name:        "loop8-b24-pqc-no-followup",
			Timeout:     2 * time.Second,
			Concurrency: 1,
		}, pqcPol)
		if runErr != nil {
			t.Fatalf("probe.Run(PackPQC): %v", runErr)
		}
		if len(rep.TLSProbes) != 1 || !rep.TLSProbes[0].TCPConnected || rep.TLSProbes[0].CleartextObserved {
			t.Fatalf("expected TCPConnected=true, CleartextObserved=false under PackPQC, got %+v", rep.TLSProbes)
		}
		if headCount.Load() != 0 {
			t.Fatalf("expected 0 HTTP HEAD follow-ups under PackPQC, got %d", headCount.Load())
		}
	})

	t.Run("parent_ctx_canceled_during_rst_marks_probe_incomplete", func(t *testing.T) {
		ln, listenErr := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
		if listenErr != nil {
			t.Fatalf("listen: %v", listenErr)
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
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
					var buf [64]byte
					_, _ = conn.Read(buf[:])
					cancel()
					time.Sleep(10 * time.Millisecond)
					if tc, ok := conn.(*net.TCPConn); ok {
						_ = tc.SetLinger(0)
					}
					_ = conn.Close()
				}(c)
			}
		}()

		res := verify.ProbeTLSWithOptions(ctx, ln.Addr().String(), verify.ProbeTLSOptions{
			Timeout:                2 * time.Second,
			CheckCleartextFallback: true,
		})
		if !res.TCPConnected || res.CleartextObserved || !res.ProbeIncomplete {
			t.Fatalf("expected TCPConnected=true, CleartextObserved=false, ProbeIncomplete=true when parent ctx cancels before RST fallback; got %+v", res)
		}
	})
}

// TestLoop8_Nit8_NginxRedirectScoping reproduces Nit 8:
// Path-scoped `rewrite ^/login$ https://... permanent;` and exact-match
// `location = / { return 301 https://...; }` MUST NOT suppress cleartext port-80
// discovery, while server-level redirects and catch-all `location /` or catch-all
// `rewrite` directives still suppress it.
func TestLoop8_Nit8_NginxRedirectScoping(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	writeDiscoverFixture(t, root, "nginx/nit8-redirects.conf", `
http {
  # Path-scoped rewrite leaves all other paths cleartext -> MUST be discovered.
  server {
    listen 80;
    server_name rewrite-login.example.com;
    rewrite ^/login$ https://$host$request_uri permanent;
    location / {
      proxy_pass http://app:3000;
    }
  }

  # Exact-root rewrite (^/$) leaves /api etc. cleartext -> MUST be discovered.
  server {
    listen 80;
    server_name rewrite-exact-root.example.com;
    rewrite ^/$ https://$host/ permanent;
  }

  # Non-empty suffix rewrite (^/(.+)$) leaves / cleartext -> MUST be discovered.
  server {
    listen 80;
    server_name rewrite-plus.example.com;
    rewrite ^/(.+)$ https://$host/$1 permanent;
  }

  # Exact-match location = / redirect leaves other paths cleartext -> MUST be discovered.
  server {
    listen 80;
    server_name exact-root-only.example.com;
    location = / {
      return 301 https://$host$request_uri;
    }
  }

  # Path-scoped rewrite inside location / leaves other paths cleartext -> MUST be discovered.
  server {
    listen 80;
    server_name loc-scoped-rewrite.example.com;
    location / {
      rewrite ^/login$ https://$host/login permanent;
      proxy_pass http://app:3000;
    }
  }

  # Catch-all redirects that MUST still suppress cleartext port-80 discovery.
  server {
    listen 80;
    server_name server-return301.example.com;
    return 301 https://$host$request_uri;
  }

  server {
    listen 80;
    server_name loc-catchall.example.com;
    location / {
      return 301 https://$host$request_uri;
    }
  }

  server {
    listen 80;
    server_name loc-preferential-catchall.example.com;
    location ^~ / {
      return 301 https://$host$request_uri;
    }
  }

  server {
    listen 80;
    server_name rewrite-caret.example.com;
    rewrite ^ https://$host$request_uri permanent;
  }

  server {
    listen 80;
    server_name rewrite-caret-slash.example.com;
    rewrite ^/ https://$host$request_uri permanent;
  }

  server {
    listen 80;
    server_name rewrite-slash-capture.example.com;
    rewrite ^/(.*)$ https://$host/$1 permanent;
  }

  server {
    listen 80;
    server_name rewrite-bare-capture.example.com;
    rewrite (.*) https://$host$1 redirect;
  }

  server {
    listen 80;
    server_name rewrite-caret-dotstar.example.com;
    rewrite ^.* https://$host$request_uri permanent;
  }
}
`)

	hardTargets, err := (probe.DiscoverOptions{Pack: model.PackHardening}).Discover(root)
	if err != nil {
		t.Fatalf("DiscoverOptions(hardening).Discover: %v", err)
	}
	got := make(map[string]probe.DiscoveredTarget, len(hardTargets))
	for _, dt := range hardTargets {
		got[dt.Target.String()] = dt
	}

	mustDiscover := []string{
		"tls://rewrite-login.example.com:80",
		"tls://rewrite-exact-root.example.com:80",
		"tls://rewrite-plus.example.com:80",
		"tls://exact-root-only.example.com:80",
		"tls://loc-scoped-rewrite.example.com:80",
	}
	for _, want := range mustDiscover {
		dt, ok := got[want]
		if !ok {
			t.Errorf("expected path-scoped/exact-root redirect server %s to still be discovered as cleartext (got=%v)", want, got)
			continue
		}
		if !dt.DeclaredCleartext {
			t.Errorf("expected %s to have DeclaredCleartext=true, got %+v", want, dt)
		}
	}

	mustSuppress := []string{
		"tls://server-return301.example.com:80",
		"tls://loc-catchall.example.com:80",
		"tls://loc-preferential-catchall.example.com:80",
		"tls://rewrite-caret.example.com:80",
		"tls://rewrite-caret-slash.example.com:80",
		"tls://rewrite-slash-capture.example.com:80",
		"tls://rewrite-bare-capture.example.com:80",
		"tls://rewrite-caret-dotstar.example.com:80",
	}
	for _, excluded := range mustSuppress {
		if _, exists := got[excluded]; exists {
			t.Errorf("full HTTPS redirect server %s should remain suppressed from cleartext discovery", excluded)
		}
	}
}

// TestLoop8_Nit9_BareIPv6Normalization_ExposureKindAndCFNVisitCap reproduces Nit 9:
//  1. Bare IPv6 literals (::1, 2001:db8::1, [::1]) normalize to [<ip>]:443 in verify.ProbeTLSWithOptions.
//  2. Empty or non-normalized res.Target.Kind normalizes consistently in probe.DiffExposure.
//  3. Exponential YAML alias DAGs in CloudFormation Ref/LoadBalancerArn graphs are bounded by the shared node-visit budget.
func TestLoop8_Nit9_BareIPv6Normalization_ExposureKindAndCFNVisitCap(t *testing.T) {
	t.Parallel()
	t.Run("bare_ipv6_target_normalizes_to_bracketed_443", func(t *testing.T) {
		cases := []struct {
			input string
			want  string
		}{
			{input: "::1", want: "[::1]:443"},
			{input: "2001:db8::1", want: "[2001:db8::1]:443"},
			{input: "[::1]", want: "[::1]:443"},
			{input: " [2001:0db8::1] ", want: "[2001:db8::1]:443"},
		}
		for _, tc := range cases {
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			res := verify.ProbeTLSWithOptions(ctx, tc.input, verify.ProbeTLSOptions{
				Timeout: 500 * time.Millisecond,
			})
			if res.Target != tc.want {
				t.Errorf("ProbeTLSWithOptions(%q).Target = %q, want %q", tc.input, res.Target, tc.want)
			}
			if strings.Contains(res.Error, "too many colons") || strings.Contains(res.Error, "missing port") {
				t.Errorf("ProbeTLSWithOptions(%q) failed address parsing instead of normalizing IPv6: %q", tc.input, res.Error)
			}
		}
	})

	t.Run("diff_exposure_normalizes_empty_and_padded_target_kind", func(t *testing.T) {
		hardPol, err := policy.Default("")
		if err != nil {
			t.Fatal(err)
		}
		hardPol.Pack = model.PackHardening

		discovered := []probe.DiscoveredTarget{
			{
				Target:            probe.Target{Kind: probe.TargetTLS, Addr: "app.example.com:80"},
				SourceFile:        "nginx/app.conf",
				SourceKind:        "nginx",
				Line:              12,
				DeclaredExposure:  model.ExposurePublic,
				ExposureLayer:     probe.ExposureLayerTransport,
				DeclaredCleartext: true,
			},
			{
				Target:           probe.Target{Kind: probe.TargetJWKS, Addr: "http://idp.example.com/jwks.json"},
				SourceFile:       "envoy/idp.yaml",
				SourceKind:       "envoy",
				Line:             28,
				DeclaredExposure: model.ExposurePublic,
				ExposureLayer:    probe.ExposureLayerTransport,
			},
			{
				Target:           probe.Target{Kind: probe.TargetOIDC, Addr: "http://sso.example.com/.well-known/openid-configuration"},
				SourceFile:       "envoy/sso.yaml",
				SourceKind:       "envoy",
				Line:             41,
				DeclaredExposure: model.ExposurePublic,
				ExposureLayer:    probe.ExposureLayerTransport,
			},
		}

		results := []probe.Result{
			{
				// Empty Kind MUST normalize to TargetTLS and match nginx/app.conf:12.
				Target:            probe.Target{Kind: "", Addr: "app.example.com:80"},
				TCPConnected:      true,
				CleartextObserved: true,
				Vantage:           probe.VantageExternal,
			},
			{
				// Uppercase/whitespace Kind MUST normalize to TargetJWKS and trigger Case 2b.
				Target:       probe.Target{Kind: probe.TargetKind(" JWKS "), Addr: "http://idp.example.com/jwks.json"},
				Reachable:    true,
				TCPConnected: true,
				Vantage:      probe.VantageExternal,
				JWKS: &probe.JWKSProbeResult{
					URL:          "http://idp.example.com/jwks.json",
					TCPConnected: true,
				},
			},
			{
				// Uppercase Kind MUST normalize to TargetOIDC and trigger Case 2b.
				Target:       probe.Target{Kind: probe.TargetKind("OIDC"), Addr: "http://sso.example.com/.well-known/openid-configuration"},
				Reachable:    true,
				TCPConnected: true,
				Vantage:      probe.VantageExternal,
				JWKS: &probe.JWKSProbeResult{
					URL:          "http://sso.example.com/.well-known/openid-configuration",
					TCPConnected: true,
				},
			},
		}

		findings := probe.DiffExposure(discovered, results, hardPol)
		if len(findings) != 3 {
			t.Fatalf("expected 3 LATIS-HARD-004 findings for empty TLS + normalized JWKS/OIDC kinds, got %d: %+v", len(findings), findings)
		}

		wantByFile := map[string]int{
			"nginx/app.conf": 12,
			"envoy/idp.yaml": 28,
			"envoy/sso.yaml": 41,
		}
		for _, f := range findings {
			if f.RuleID != policy.RuleHardeningExposureDrift {
				t.Errorf("unexpected rule %s in finding %+v", f.RuleID, f)
			}
			wantLine, ok := wantByFile[f.File]
			if !ok || f.Line != wantLine {
				t.Errorf("unexpected finding provenance file=%q line=%d (want line %d): %+v", f.File, f.Line, wantLine, f)
			}
			delete(wantByFile, f.File)
		}
		if len(wantByFile) != 0 {
			t.Fatalf("missing expected findings for files: %v", wantByFile)
		}
	})

	t.Run("cfn_yaml_alias_dag_bounded_by_shared_visit_budget", func(t *testing.T) {
		root := t.TempDir()
		var sb strings.Builder
		sb.WriteString("AWSTemplateFormatVersion: '2010-09-09'\n")
		sb.WriteString("Parameters:\n")
		sb.WriteString("  L0: &a0\n")
		sb.WriteString("    - !Ref InternalALB\n")
		sb.WriteString("    - !Ref InternalALB\n")
		// 24 levels of binary alias fan-out = 2^24 (~16.7M) DAG paths without a shared visit budget.
		for level := 1; level <= 24; level++ {
			fmt.Fprintf(&sb, "  L%d: &a%d\n    - *a%d\n    - *a%d\n", level, level, level-1, level-1)
		}
		sb.WriteString("Resources:\n")
		sb.WriteString("  InternalALB:\n")
		sb.WriteString("    Type: AWS::ElasticLoadBalancingV2::LoadBalancer\n")
		sb.WriteString("    Properties:\n")
		sb.WriteString("      Scheme: internal\n")
		sb.WriteString("      DNSName: internal-dag.example.com\n")
		sb.WriteString("  Listener:\n")
		sb.WriteString("    Type: AWS::ElasticLoadBalancingV2::Listener\n")
		sb.WriteString("    Properties:\n")
		sb.WriteString("      LoadBalancerArn: *a24\n")
		sb.WriteString("  Record:\n")
		sb.WriteString("    Type: AWS::Route53::RecordSet\n")
		sb.WriteString("    Properties:\n")
		sb.WriteString("      Name: dag.example.com\n")
		sb.WriteString("      AliasTarget:\n")
		sb.WriteString("        DNSName: *a24\n")

		writeDiscoverFixture(t, root, "cfn/alias-dag.yaml", sb.String())

		start := time.Now()
		targets, err := (probe.DiscoverOptions{Pack: model.PackHardening}).Discover(root)
		elapsed := time.Since(start)
		if err != nil {
			t.Fatalf("Discover on CFN alias DAG failed: %v", err)
		}
		if elapsed > 2*time.Second {
			t.Fatalf("Discover on CFN alias DAG took %v (expected bounded traversal well under 2s)", elapsed)
		}
		foundALB := false
		for _, dt := range targets {
			if dt.Target.CanonicalKey() == "tls://internal-dag.example.com:443" {
				foundALB = true
				if dt.DeclaredExposure != model.ExposurePrivate {
					t.Fatalf("expected internal-dag.example.com exposure=private, got %q", dt.DeclaredExposure)
				}
			}
		}
		if !foundALB {
			t.Fatalf("expected internal-dag.example.com to be discovered cleanly, got %+v", targets)
		}
	})
}
