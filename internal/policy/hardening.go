package policy

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
)

const (
	defaultHardeningBroadIPv4MinBits = 8
	defaultHardeningBroadIPv6MinBits = 16
)

var (
	defaultHardeningSensitivePorts          = []int{22, 3389, 5432, 3306, 6379, 27017, 9200, 2379, 6443}
	defaultHardeningSensitivePaths          = []string{"/admin", "/internal", "/metrics", "/debug"}
	defaultHardeningJWTSensitivePaths       = []string{"/admin", "/internal", "/metrics", "/debug", "/api", "/auth"}
	defaultSortedHardeningSensitivePaths    = canonicalHardeningPathSet(defaultHardeningSensitivePaths)
	defaultSortedHardeningJWTSensitivePaths = canonicalHardeningPathSet(defaultHardeningJWTSensitivePaths)
)

func canonicalHardeningPathSet(raw []string) []string {
	if len(raw) == 0 {
		return nil
	}
	out := make([]string, 0, len(raw))
	for _, s := range raw {
		norm := strings.ToLower(strings.TrimSpace(s))
		if norm == "" {
			continue
		}
		out = append(out, norm)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func (p Policy) hardeningAuditConfigDigest() string {
	v4 := p.hardeningBroadIPv4MinBits()
	v6 := p.hardeningBroadIPv6MinBits()
	ports := p.hardeningSensitivePorts()
	paths := canonicalHardeningPathSet(p.hardeningSensitivePaths())
	jwtPaths := canonicalHardeningPathSet(p.hardeningJWTSensitivePaths())
	if v4 == defaultHardeningBroadIPv4MinBits &&
		v6 == defaultHardeningBroadIPv6MinBits &&
		slices.Equal(ports, defaultHardeningSensitivePorts) &&
		slices.Equal(paths, defaultSortedHardeningSensitivePaths) &&
		slices.Equal(jwtPaths, defaultSortedHardeningJWTSensitivePaths) {
		return ""
	}
	h := sha256.New()
	_, _ = fmt.Fprintf(h, "v4:%d;v6:%d;ports:%d:", v4, v6, len(ports))
	for _, port := range ports {
		_, _ = fmt.Fprintf(h, "%d;", port)
	}
	writeStrList := func(tag string, items []string) {
		_, _ = fmt.Fprintf(h, "%s:%d:", tag, len(items))
		for _, s := range items {
			_, _ = fmt.Fprintf(h, "%d:%s|", len(s), s)
		}
	}
	writeStrList("paths", paths)
	writeStrList("jwt", jwtPaths)
	return hex.EncodeToString(h.Sum(nil)[:16])
}

func (p Policy) hardeningSensitivePorts() []int {
	if len(p.HardeningSensitivePorts) > 0 {
		return p.HardeningSensitivePorts
	}
	return defaultHardeningSensitivePorts
}

func (p Policy) hardeningSensitivePaths() []string {
	if len(p.HardeningSensitivePaths) > 0 {
		return p.HardeningSensitivePaths
	}
	return defaultHardeningSensitivePaths
}

func (p Policy) hardeningJWTSensitivePaths() []string {
	if len(p.HardeningJWTSensitivePaths) > 0 {
		return p.HardeningJWTSensitivePaths
	}
	return defaultHardeningJWTSensitivePaths
}

func (p Policy) hardeningBroadIPv4MinBits() int {
	if p.HardeningBroadIPv4MinBits > 0 {
		return p.HardeningBroadIPv4MinBits
	}
	return defaultHardeningBroadIPv4MinBits
}

func (p Policy) hardeningBroadIPv6MinBits() int {
	if p.HardeningBroadIPv6MinBits > 0 {
		return p.HardeningBroadIPv6MinBits
	}
	return defaultHardeningBroadIPv6MinBits
}

// EffectiveHardeningSensitivePorts returns a copy of the sensitive ports evaluated by LATIS-HARD-002.
func (p Policy) EffectiveHardeningSensitivePorts() []int {
	return slices.Clone(p.hardeningSensitivePorts())
}

func isPublicCIDRKeyword(raw string) bool {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "0.0.0.0/0", "::/0", "*", "any", "internet":
		return true
	default:
		return false
	}
}

// IsPublicCIDR reports whether raw denotes an internet-wide CIDR or wildcard source keyword.
func IsPublicCIDR(raw string) bool {
	s := strings.TrimSpace(raw)
	if isPublicCIDRKeyword(s) {
		return true
	}
	pfx, err := netip.ParsePrefix(s)
	if err != nil {
		return false
	}
	if pfx.Bits() <= 1 {
		return true
	}
	if pfx.Addr().Is4In6() && pfx.Bits() <= 97 {
		return true
	}
	return false
}

// IsOverlyBroadCIDR reports whether raw is internet-wide or broader than the policy's
// IPv4/IPv6 minimum prefix lengths for LATIS-HARD-002.
func (p Policy) IsOverlyBroadCIDR(raw string) bool {
	s := strings.TrimSpace(raw)
	if IsPublicCIDR(s) {
		return true
	}
	pfx, err := netip.ParsePrefix(s)
	if err != nil {
		return false
	}
	pfx = pfx.Masked()
	addr := pfx.Addr()
	minV4 := p.hardeningBroadIPv4MinBits()
	if addr.Is4() {
		return pfx.Bits() < minV4
	}
	if addr.Is4In6() {
		return pfx.Bits() < 96+minV4
	}
	return !addr.IsPrivate() && pfx.Bits() < p.hardeningBroadIPv6MinBits()
}

type cidrV4Interval struct {
	start uint32
	end   uint32
}

type cidrU128 struct {
	hi uint64
	lo uint64
}

type cidrV6Interval struct {
	start cidrU128
	end   cidrU128
}

func cmpCidrU128(a, b cidrU128) int {
	if a.hi < b.hi {
		return -1
	}
	if a.hi > b.hi {
		return 1
	}
	if a.lo < b.lo {
		return -1
	}
	if a.lo > b.lo {
		return 1
	}
	return 0
}

func addOneCidrU128(a cidrU128) cidrU128 {
	if a.lo == math.MaxUint64 {
		return cidrU128{hi: a.hi + 1, lo: 0}
	}
	return cidrU128{hi: a.hi, lo: a.lo + 1}
}

// CIDRListCoversInternet reports whether the union of cidrs covers the entire IPv4 or IPv6 address space.
func CIDRListCoversInternet(cidrs []string) bool {
	var v4 []cidrV4Interval
	var v6 []cidrV6Interval

	for _, raw := range cidrs {
		s := strings.TrimSpace(raw)
		if isPublicCIDRKeyword(s) {
			return true
		}
		p, err := netip.ParsePrefix(s)
		if err != nil {
			continue
		}
		p = p.Masked()
		addr := p.Addr()
		bits := p.Bits()
		if addr.Is4() {
			if bits == 0 {
				return true
			}
			b := addr.As4()
			start := binary.BigEndian.Uint32(b[:])
			hostBits := uint(32 - bits)
			mask := (uint32(1) << hostBits) - 1
			v4 = append(v4, cidrV4Interval{start: start, end: start | mask})
			continue
		}
		if addr.Is6() {
			if bits == 0 {
				return true
			}
			b := addr.As16()
			hi := binary.BigEndian.Uint64(b[0:8])
			lo := binary.BigEndian.Uint64(b[8:16])
			hostBits := uint(128 - bits)
			endHi, endLo := hi, lo
			switch {
			case hostBits == 0:
			case hostBits < 64:
				endLo |= (uint64(1) << hostBits) - 1
			case hostBits == 64:
				endLo = math.MaxUint64
			default:
				endHi |= (uint64(1) << (hostBits - 64)) - 1
				endLo = math.MaxUint64
			}
			v6 = append(v6, cidrV6Interval{
				start: cidrU128{hi: hi, lo: lo},
				end:   cidrU128{hi: endHi, lo: endLo},
			})
		}
	}

	if len(v4) > 0 {
		sort.Slice(v4, func(i, j int) bool {
			if v4[i].start != v4[j].start {
				return v4[i].start < v4[j].start
			}
			return v4[i].end < v4[j].end
		})
		if v4[0].start == 0 {
			curEnd := v4[0].end
			for _, iv := range v4[1:] {
				if curEnd == math.MaxUint32 {
					return true
				}
				if iv.start > curEnd+1 {
					break
				}
				if iv.end > curEnd {
					curEnd = iv.end
				}
			}
			if curEnd == math.MaxUint32 {
				return true
			}
		}
	}

	if len(v6) > 0 {
		sort.Slice(v6, func(i, j int) bool {
			if c := cmpCidrU128(v6[i].start, v6[j].start); c != 0 {
				return c < 0
			}
			return cmpCidrU128(v6[i].end, v6[j].end) < 0
		})
		zero := cidrU128{}
		max128 := cidrU128{hi: math.MaxUint64, lo: math.MaxUint64}
		if v6[0].start == zero {
			curEnd := v6[0].end
			for _, iv := range v6[1:] {
				if curEnd == max128 {
					return true
				}
				if cmpCidrU128(iv.start, addOneCidrU128(curEnd)) > 0 {
					break
				}
				if cmpCidrU128(iv.end, curEnd) > 0 {
					curEnd = iv.end
				}
			}
			if curEnd == max128 {
				return true
			}
		}
	}

	return false
}

// SensitivePortsExposedByRange returns policy-defined sensitive ports covered by the given range and protocol.
func (p Policy) SensitivePortsExposedByRange(fromPort, toPort int, hasRange bool, proto string) []int {
	ports := p.hardeningSensitivePorts()
	pLower := strings.ToLower(strings.TrimSpace(proto))
	if pLower == "-1" || pLower == "all" || pLower == "*" {
		return slices.Clone(ports)
	}
	if !hasRange {
		return nil
	}
	if fromPort > toPort {
		fromPort, toPort = toPort, fromPort
	}
	if (fromPort <= 0 && toPort >= 65535) || (fromPort == 1 && toPort >= 65535) {
		return slices.Clone(ports)
	}
	var out []int
	for _, sp := range ports {
		if fromPort <= sp && sp <= toPort {
			out = append(out, sp)
		}
	}
	return out
}

// SensitivePortsExposedBySpec returns policy-defined sensitive ports covered by a port spec (single port, range, or wildcard).
func (p Policy) SensitivePortsExposedBySpec(spec string) []int {
	s := strings.TrimSpace(spec)
	if s == "" {
		return nil
	}
	if s == "*" || strings.EqualFold(s, "all") {
		return slices.Clone(p.hardeningSensitivePorts())
	}
	if dash := strings.IndexByte(s, '-'); dash >= 0 {
		lo, errLo := strconv.Atoi(strings.TrimSpace(s[:dash]))
		hi, errHi := strconv.Atoi(strings.TrimSpace(s[dash+1:]))
		if errLo == nil && errHi == nil {
			return p.SensitivePortsExposedByRange(lo, hi, true, "tcp")
		}
		return nil
	}
	port, err := strconv.Atoi(s)
	if err != nil {
		return nil
	}
	return p.SensitivePortsExposedByRange(port, port, true, "tcp")
}

// PortRangeExposesSensitive describes whether a port range and protocol expose any policy-defined sensitive port.
func (p Policy) PortRangeExposesSensitive(fromPort, toPort int, hasRange bool, proto string) (string, bool) {
	pLower := strings.ToLower(strings.TrimSpace(proto))
	if pLower == "-1" || pLower == "all" || pLower == "*" {
		return "all ports (protocol " + proto + ")", true
	}
	if !hasRange {
		return "", false
	}
	if fromPort > toPort {
		fromPort, toPort = toPort, fromPort
	}
	if fromPort <= 0 && toPort >= 65535 {
		return fmt.Sprintf("all ports (%d-%d)", fromPort, toPort), true
	}
	if fromPort == 1 && toPort >= 65535 {
		return fmt.Sprintf("all ports (%d-%d)", fromPort, toPort), true
	}
	for _, sp := range p.hardeningSensitivePorts() {
		if fromPort <= sp && sp <= toPort {
			return fmt.Sprintf("port %d", sp), true
		}
	}
	return "", false
}

// PortSpecExposesSensitive describes whether a port spec (single port, range, or wildcard) exposes any policy-defined sensitive port.
func (p Policy) PortSpecExposesSensitive(spec string) (string, bool) {
	s := strings.TrimSpace(spec)
	if s == "" {
		return "", false
	}
	if s == "*" || strings.EqualFold(s, "all") {
		return "all ports (*)", true
	}
	if dash := strings.IndexByte(s, '-'); dash >= 0 {
		lo, errLo := strconv.Atoi(strings.TrimSpace(s[:dash]))
		hi, errHi := strconv.Atoi(strings.TrimSpace(s[dash+1:]))
		if errLo == nil && errHi == nil {
			return p.PortRangeExposesSensitive(lo, hi, true, "tcp")
		}
		return "", false
	}
	port, err := strconv.Atoi(s)
	if err != nil {
		return "", false
	}
	return p.PortRangeExposesSensitive(port, port, true, "tcp")
}

// IsSensitiveEndpointPath reports whether raw matches a policy-defined sensitive endpoint path prefix.
func (p Policy) IsSensitiveEndpointPath(raw string) bool {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return false
	}
	// Strip leading regex anchors such as "^" in nginx regex locations (e.g. `~* ^/admin`).
	s = strings.TrimLeft(s, "^")
	if idx := strings.IndexAny(s, "?$"); idx >= 0 {
		s = s[:idx]
	}
	for _, prefix := range p.hardeningSensitivePaths() {
		norm := strings.ToLower(strings.TrimSpace(prefix))
		if norm == "" {
			continue
		}
		if s == norm || strings.HasPrefix(s, norm+"/") || strings.HasPrefix(s, norm+"(") || strings.HasPrefix(s, norm+".") {
			return true
		}
	}
	return false
}

// IsSensitiveJWTPath reports whether raw targets a policy-defined sensitive endpoint or JWT-protected path.
func (p Policy) IsSensitiveJWTPath(raw string) bool {
	if p.IsSensitiveEndpointPath(raw) {
		return true
	}
	pl := strings.ToLower(strings.TrimSpace(raw))
	for _, sp := range p.hardeningJWTSensitivePaths() {
		norm := strings.ToLower(strings.TrimSpace(sp))
		if norm == "" {
			continue
		}
		if pl == norm || strings.HasPrefix(pl, norm+"/") {
			return true
		}
	}
	return false
}

// JWTPrefixMayMatchSensitivePath reports whether a route prefix may match any policy-defined sensitive JWT or endpoint path.
func (p Policy) JWTPrefixMayMatchSensitivePath(raw string, pathSeparated bool) bool {
	pl := strings.ToLower(strings.TrimSpace(raw))
	if pl == "" || pl == "/" {
		return true
	}
	if p.IsSensitiveJWTPath(pl) {
		return true
	}
	for _, list := range [][]string{p.hardeningJWTSensitivePaths(), p.hardeningSensitivePaths()} {
		for _, sp := range list {
			norm := strings.ToLower(strings.TrimSpace(sp))
			if norm == "" {
				continue
			}
			if !pathSeparated {
				if strings.HasPrefix(norm, pl) {
					return true
				}
			} else if pl == norm || strings.HasPrefix(norm, pl+"/") {
				return true
			}
		}
	}
	return false
}
