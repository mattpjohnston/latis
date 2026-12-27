package verify

import (
	"context"
	"net"
	"testing"
	"time"
)

func TestDialGuardedAddrsFallbackWithinSharedDeadline(t *testing.T) {
	t.Parallel()

	ips := []net.IPAddr{
		{IP: net.ParseIP("2001:db8::1")},
		{IP: net.ParseIP("198.51.100.2")},
	}

	t.Run("hanging_first_address_falls_back_to_second_under_short_deadline", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
		defer cancel()

		var dialed []string
		start := time.Now()
		c1, c2 := net.Pipe()
		defer func() { _ = c2.Close() }()

		got, err := dialGuardedAddrs(ctx, func(attemptCtx context.Context, _ string, addr string) (net.Conn, error) {
			dialed = append(dialed, addr)
			if len(dialed) == 1 {
				<-attemptCtx.Done()
				return nil, attemptCtx.Err()
			}
			return c1, nil
		}, "tcp", ips, "443")
		elapsed := time.Since(start)
		if err != nil {
			_ = c1.Close()
			t.Fatalf("expected fallback to second address to succeed, got %v (dialed=%v elapsed=%v)", err, dialed, elapsed)
		}
		_ = got.Close()
		if len(dialed) != 2 || dialed[0] != "[2001:db8::1]:443" || dialed[1] != "198.51.100.2:443" {
			t.Fatalf("unexpected dial sequence: %v", dialed)
		}
		if elapsed >= 300*time.Millisecond {
			t.Fatalf("expected first hanging address to yield before full deadline expired, elapsed=%v", elapsed)
		}
	})

	t.Run("fast_failure_preserves_remaining_budget_for_last_address", func(t *testing.T) {
		now := time.Now()
		deadline := now.Add(5 * time.Second)
		first := partialDialDeadline(now, deadline, 2)
		if got := first.Sub(now); got != 2500*time.Millisecond {
			t.Fatalf("partialDialDeadline(2) = %v, want 2.5s", got)
		}
		last := partialDialDeadline(now.Add(10*time.Millisecond), deadline, 1)
		if !last.Equal(deadline) {
			t.Fatalf("partialDialDeadline(1) = %v, want full deadline %v", last, deadline)
		}
	})
}
