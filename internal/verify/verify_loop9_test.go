package verify_test

import (
	"context"
	"crypto/tls"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/mattpjohnston/latis/internal/verify"
)

// TestLoop9_Nit5_NormalizeTLSTargetAndEmptyInput verifies that empty,
// whitespace-only, or empty-host targets fail cleanly without rewriting to
// ":443" or dialing loopback, while bare IPv6, bracketed IPv6, bare host, and
// host:port targets continue to normalize accurately.
func TestLoop9_Nit5_NormalizeTLSTargetAndEmptyInput(t *testing.T) {
	t.Run("empty_and_whitespace_targets_rejected_without_dialing", func(t *testing.T) {
		inputs := []string{
			"",
			"   ",
			"\t\n ",
			":",
			" : ",
			"[]:",
			":443",
			"[]:443",
			"[]",
			"[   ]",
			"[   ]:",
			"[   ]:443",
		}
		for _, raw := range inputs {
			res := verify.ProbeTLSWithOptions(t.Context(), raw, verify.ProbeTLSOptions{
				Timeout: 500 * time.Millisecond,
			})
			if res.Target != "" {
				t.Errorf("ProbeTLSWithOptions(%q).Target = %q, want empty", raw, res.Target)
			}
			if res.Error != "empty TLS probe target" {
				t.Errorf("ProbeTLSWithOptions(%q).Error = %q, want %q", raw, res.Error, "empty TLS probe target")
			}
			if res.TCPConnected {
				t.Errorf("ProbeTLSWithOptions(%q).TCPConnected = true, want false", raw)
			}
			if res.ProbeIncomplete {
				t.Errorf("ProbeTLSWithOptions(%q).ProbeIncomplete = true, want false", raw)
			}

			resDirect := verify.ProbeTLS(t.Context(), raw, true, 500*time.Millisecond)
			if resDirect.Target != "" || resDirect.Error != "empty TLS probe target" || resDirect.TCPConnected || resDirect.ProbeIncomplete {
				t.Errorf("ProbeTLS(%q) = %+v, want empty target with %q and no dial", raw, resDirect, "empty TLS probe target")
			}
		}
	})

	t.Run("valid_ipv6_host_and_hostport_targets_normalize_properly", func(t *testing.T) {
		cases := []struct {
			input string
			want  string
		}{
			{input: "::1", want: "[::1]:443"},
			{input: "[::1]:443", want: "[::1]:443"},
			{input: "2001:db8::1", want: "[2001:db8::1]:443"},
			{input: "[::1]", want: "[::1]:443"},
			{input: " [2001:0db8::1] ", want: "[2001:db8::1]:443"},
			{input: "[::1]:", want: "[::1]:443"},
			{input: "[2001:db8::1]:8443", want: "[2001:db8::1]:8443"},
			{input: "example.com", want: "example.com:443"},
			{input: " example.com ", want: "example.com:443"},
			{input: "example.com:", want: "example.com:443"},
			{input: "example.com:8443", want: "example.com:8443"},
			{input: "127.0.0.1", want: "127.0.0.1:443"},
			{input: "127.0.0.1:443", want: "127.0.0.1:443"},
			{input: "127.0.0.1:8443", want: "127.0.0.1:8443"},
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
			if strings.Contains(res.Error, "too many colons") || strings.Contains(res.Error, "missing port") || strings.Contains(strings.ToLower(res.Error), "empty") {
				t.Errorf("ProbeTLSWithOptions(%q) failed target validation/parsing: %q", tc.input, res.Error)
			}
			if !res.ProbeIncomplete {
				t.Errorf("ProbeTLSWithOptions(%q) with canceled ctx expected ProbeIncomplete=true, got %+v", tc.input, res)
			}
		}
	})

	t.Run("real_loopback_host_port_still_handshakes", func(t *testing.T) {
		cert := generateTwoCertChain(t)
		ln := startLoopbackTLSServer(t, &tls.Config{
			Certificates:     []tls.Certificate{cert},
			MinVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
		})
		res := verify.ProbeTLSWithOptions(t.Context(), " "+ln.Addr().String()+" ", verify.ProbeTLSOptions{
			InsecureSkipVerify: true,
			Timeout:            3 * time.Second,
		})
		if res.Error != "" {
			t.Fatalf("unexpected probe error: %s", res.Error)
		}
		if res.Target != ln.Addr().String() {
			t.Fatalf("Target = %q, want %q", res.Target, ln.Addr().String())
		}
		if !res.TCPConnected || !res.PQCKEXActive {
			t.Fatalf("expected connected PQC TLS 1.3 handshake, got %+v", res)
		}

		_, port, err := net.SplitHostPort(ln.Addr().String())
		if err != nil {
			t.Fatalf("net.SplitHostPort(%q): %v", ln.Addr().String(), err)
		}
		for _, emptyHost := range []string{":" + port, "[]:" + port, "[   ]:" + port} {
			emptyRes := verify.ProbeTLSWithOptions(t.Context(), emptyHost, verify.ProbeTLSOptions{
				InsecureSkipVerify: true,
				Timeout:            500 * time.Millisecond,
			})
			if emptyRes.Target != "" || emptyRes.Error != "empty TLS probe target" || emptyRes.TCPConnected || emptyRes.ProbeIncomplete {
				t.Errorf("ProbeTLSWithOptions(%q) = %+v, want empty target error without dialing live loopback listener", emptyHost, emptyRes)
			}
		}
	})
}
