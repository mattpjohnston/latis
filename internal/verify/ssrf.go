package verify

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"
)

// SSRFPolicy configures optional DNS-resolved dial restrictions in DialGuarded.
// Cloud IMDS/metadata hostnames, metadata IPs (including 100.100.100.200 and
// NAT64-embedded IMDS), link-local, multicast, unspecified, 64:ff9b:1::/48, and
// reserved/tunneling SSRF prefixes are ALWAYS blocked regardless of zero-value
// SSRFPolicy fields.
type SSRFPolicy struct {
	// BlockLoopback rejects loopback addresses (127.0.0.0/8, ::1, localhost).
	BlockLoopback bool
	// BlockPrivate rejects RFC 1918, RFC 4193 private IP addresses
	// (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, fc00::/7), CGNAT/Tailscale
	// (100.64.0.0/10), and well-known NAT64 (64:ff9b::/96).
	BlockPrivate bool
	// PinnedLoopbackHost and PinnedLoopbackPort optionally restrict loopback
	// dials (when BlockLoopback is false) to one exact loopback host and port,
	// preventing redirect or follow-up URL pivoting to sibling loopback services.
	PinnedLoopbackHost string
	PinnedLoopbackPort string
}

var (
	blockedMetadataIPs = []netip.Addr{
		netip.MustParseAddr("169.254.169.254"), // AWS/GCP/Azure/DO/Oracle IPv4 IMDS
		netip.MustParseAddr("fd00:ec2::253"),   // AWS EC2 IPv6 DNS / VPC metadata service
		netip.MustParseAddr("fd00:ec2::254"),   // AWS EC2 IPv6 IMDS
		netip.MustParseAddr("100.100.100.200"), // Alibaba Cloud IMDS
	}

	nat64WellKnownPrefix = netip.MustParsePrefix("64:ff9b::/96")

	blockedUnconditionalSSRFPrefixes = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),       // "this network" (routes to loopback on Linux)
		netip.MustParsePrefix("169.254.0.0/16"),  // IPv4 link-local / cloud IMDS
		netip.MustParsePrefix("192.0.0.0/24"),    // IETF protocol assignments
		netip.MustParsePrefix("198.18.0.0/15"),   // benchmarking
		netip.MustParsePrefix("240.0.0.0/4"),     // reserved / broadcast
		netip.MustParsePrefix("fe80::/10"),       // IPv6 link-local
		netip.MustParsePrefix("64:ff9b:1::/48"),  // DNS64 / NAT64 local-use prefix (RFC 8215; arbitrary embedded IMDS offsets)
		netip.MustParsePrefix("::ffff:0:0:0/96"), // SIIT IPv4-translated addresses (RFC 2765)
		netip.MustParsePrefix("::/96"),           // deprecated IPv4-compatible IPv6
		netip.MustParsePrefix("2001::/32"),       // Teredo tunneling (RFC 4380)
		netip.MustParsePrefix("2002::/16"),       // 6to4
	}

	privateOnlySSRFPrefixes = []netip.Prefix{
		netip.MustParsePrefix("100.64.0.0/10"), // CGNAT / Tailscale (RFC 6598); 100.100.100.200 stays blocked via blockedMetadataIPs
		nat64WellKnownPrefix,                   // DNS64 / NAT64 well-known prefix (RFC 6052); embedded IMDS checked below
	}
)

// IsBlockedIMDSHostname reports whether host names a cloud instance metadata
// service (AWS, GCP, Azure, Alibaba) that must never be dialed by live probes.
func IsBlockedIMDSHostname(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") {
		h = h[1 : len(h)-1]
	}
	switch h {
	case "metadata", "metadata.google.internal", "metadata.goog",
		"instance-data", "instance-data.ec2.internal", "metadata.ec2.internal",
		"metadata.azure.internal", "metadata.azure.com", "metadata.nic.internal",
		"169.254.169.254", "100.100.100.200", "fd00:ec2::253", "fd00:ec2::254":
		return true
	}
	if strings.HasSuffix(h, ".metadata.google.internal") ||
		strings.HasSuffix(h, ".metadata.goog") ||
		strings.HasSuffix(h, ".metadata.azure.com") ||
		strings.HasSuffix(h, ".metadata.azure.internal") ||
		strings.HasSuffix(h, ".instance-data.ec2.internal") ||
		strings.HasSuffix(h, ".metadata.ec2.internal") {
		return true
	}
	if (strings.HasPrefix(h, "instance-data.") || strings.HasPrefix(h, "metadata.")) &&
		(strings.HasSuffix(h, ".ec2.internal") || strings.HasSuffix(h, ".compute.internal")) {
		return true
	}
	return false
}

// IsExplicitLoopbackHost reports whether host is an explicit loopback hostname
// (localhost or *.localhost) or loopback IP literal (127.0.0.0/8, ::1).
func IsExplicitLoopbackHost(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") {
		h = h[1 : len(h)-1]
	}
	if h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return true
	}
	if addr, err := netip.ParseAddr(h); err == nil {
		return addr.WithZone("").Unmap().IsLoopback()
	}
	return false
}

// IsDisallowedSSRFAddr reports whether addr is blocked by unconditional IMDS,
// link-local, multicast, unspecified, and reserved/tunneling SSRF rules
// or by pol's loopback/private (including CGNAT and DNS64/NAT64) restrictions.
func IsDisallowedSSRFAddr(addr netip.Addr, pol SSRFPolicy) bool {
	if !addr.IsValid() {
		return true
	}
	addr = addr.WithZone("").Unmap()

	for _, blocked := range blockedMetadataIPs {
		if addr == blocked {
			return true
		}
	}
	// Check loopback before blockedUnconditionalSSRFPrefixes because ::1 falls
	// inside the deprecated IPv4-compatible ::/96 prefix.
	if addr.IsLoopback() {
		return pol.BlockLoopback
	}
	if addr.IsUnspecified() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsInterfaceLocalMulticast() {
		return true
	}
	for _, pfx := range blockedUnconditionalSSRFPrefixes {
		if pfx.Contains(addr) {
			return true
		}
	}
	for _, pfx := range privateOnlySSRFPrefixes {
		if pfx.Contains(addr) {
			if pol.BlockPrivate {
				return true
			}
			// For well-known NAT64 (64:ff9b::/96, RFC 6052), still apply
			// unconditional IMDS/link-local/unspecified/loopback checks to the
			// embedded IPv4 destination so NAT64 cannot bypass cloud IMDS blocks.
			if pfx == nat64WellKnownPrefix {
				b := addr.As16()
				embedded := netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]})
				return IsDisallowedSSRFAddr(embedded, pol)
			}
			return false
		}
	}
	if addr.IsPrivate() {
		return pol.BlockPrivate
	}
	return !addr.IsGlobalUnicast()
}

// IsDisallowedSSRFIP reports whether ip is blocked under unconditional SSRF/IMDS
// rules or pol.
func IsDisallowedSSRFIP(ip net.IP, pol SSRFPolicy) bool {
	if ip == nil {
		return true
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return true
	}
	return IsDisallowedSSRFAddr(addr, pol)
}

func sameLoopbackHost(initialHost, candidateHost string) bool {
	initNorm := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(initialHost), "."))
	candNorm := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(candidateHost), "."))
	if strings.HasPrefix(initNorm, "[") && strings.HasSuffix(initNorm, "]") {
		initNorm = initNorm[1 : len(initNorm)-1]
	}
	if strings.HasPrefix(candNorm, "[") && strings.HasSuffix(candNorm, "]") {
		candNorm = candNorm[1 : len(candNorm)-1]
	}
	if initNorm == "" || candNorm == "" {
		return false
	}
	if initIP, err1 := netip.ParseAddr(initNorm); err1 == nil {
		candIP, err2 := netip.ParseAddr(candNorm)
		if err2 != nil {
			return false
		}
		return initIP.WithZone("").Unmap() == candIP.WithZone("").Unmap()
	}
	return initNorm == candNorm
}

// DialGuarded resolves address (when not an IP literal), validates the hostname
// and every resolved IP against unconditional IMDS/SSRF rules plus pol, and
// dials only the validated IP literals so DNS rebinding cannot bypass the check.
func DialGuarded(ctx context.Context, baseDialer *net.Dialer, network, address string, pol SSRFPolicy) (net.Conn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if baseDialer == nil {
		baseDialer = &net.Dialer{Timeout: 5 * time.Second}
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	if IsBlockedIMDSHostname(host) {
		return nil, fmt.Errorf("refusing connection to blocked metadata host %q", host)
	}

	effectivePol := pol
	if !effectivePol.BlockLoopback && (effectivePol.PinnedLoopbackHost != "" || effectivePol.PinnedLoopbackPort != "") {
		if port != effectivePol.PinnedLoopbackPort || !sameLoopbackHost(effectivePol.PinnedLoopbackHost, host) {
			effectivePol.BlockLoopback = true
		}
	}

	dialCtx := ctx
	if baseDialer.Timeout > 0 {
		var cancel context.CancelFunc
		dialCtx, cancel = context.WithTimeout(ctx, baseDialer.Timeout)
		defer cancel()
	}

	if addr, parseErr := netip.ParseAddr(host); parseErr == nil {
		if IsDisallowedSSRFAddr(addr, effectivePol) {
			return nil, fmt.Errorf("refusing connection to disallowed IP %s", addr.String())
		}
		return baseDialer.DialContext(dialCtx, network, net.JoinHostPort(addr.String(), port))
	}

	if effectivePol.BlockLoopback && IsExplicitLoopbackHost(host) {
		return nil, fmt.Errorf("refusing connection to disallowed loopback host %q", host)
	}

	ips, lookupErr := net.DefaultResolver.LookupIPAddr(dialCtx, host)
	if lookupErr != nil {
		return nil, lookupErr
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("no IP addresses resolved for %q", host)
	}
	for _, ipAddr := range ips {
		if IsDisallowedSSRFIP(ipAddr.IP, effectivePol) {
			return nil, fmt.Errorf("refusing connection to host %q resolving to disallowed IP %s", host, ipAddr.IP.String())
		}
	}

	return dialGuardedAddrs(dialCtx, baseDialer.DialContext, network, ips, port)
}

// partialDialDeadline splits the remaining shared deadline across remaining
// resolved addresses so a hanging address cannot starve fallback addresses.
func partialDialDeadline(now, deadline time.Time, addrsRemaining int) time.Time {
	if deadline.IsZero() {
		return time.Time{}
	}
	timeRemaining := deadline.Sub(now)
	if timeRemaining <= 0 {
		return now
	}
	if addrsRemaining <= 1 {
		return deadline
	}
	return now.Add(timeRemaining / time.Duration(addrsRemaining))
}

func dialGuardedAddrs(
	dialCtx context.Context,
	dialFn func(ctx context.Context, network, address string) (net.Conn, error),
	network string,
	ips []net.IPAddr,
	port string,
) (net.Conn, error) {
	deadline, hasDeadline := dialCtx.Deadline()
	var lastErr error
	for i, ipAddr := range ips {
		attemptCtx := dialCtx
		var cancel context.CancelFunc
		if hasDeadline {
			attemptDeadline := partialDialDeadline(time.Now(), deadline, len(ips)-i)
			attemptCtx, cancel = context.WithDeadline(dialCtx, attemptDeadline)
		}
		c, dialErr := dialFn(attemptCtx, network, net.JoinHostPort(ipAddr.IP.String(), port))
		if cancel != nil {
			cancel()
		}
		if dialErr == nil {
			return c, nil
		}
		lastErr = dialErr
		if dialCtx.Err() != nil {
			break
		}
	}
	return nil, lastErr
}
