package tofudiff

import (
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/mattpjohnston/latis/internal/model"
)

// IngressRule represents a normalized network ingress allow rule over protocol,
// inclusive port range, and masked IP prefix.
type IngressRule struct {
	Protocol string
	FromPort int
	ToPort   int
	Prefix   netip.Prefix
}

// AllowsIngress evaluates whether rules permit traffic matching (proto, port, ip).
// It provides the executable evaluator backing ReproducibleInEvaluator counterexamples.
func AllowsIngress(rules []IngressRule, proto string, port int, ip netip.Addr) bool {
	normProto := normalizeProto(proto)
	for _, r := range rules {
		if r.Protocol != "all" && r.Protocol != normProto {
			continue
		}
		if port < r.FromPort || port > r.ToPort {
			continue
		}
		if r.Prefix.Contains(ip) {
			return true
		}
	}
	return false
}

func normalizeProto(raw string) string {
	p := strings.ToLower(strings.TrimSpace(raw))
	switch p {
	case "", "-1", "all", "*", "any":
		return "all"
	case "6":
		return "tcp"
	case "17":
		return "udp"
	case "1":
		return "icmp"
	case "58":
		return "icmpv6"
	case "132":
		return "sctp"
	default:
		return p
	}
}

func prefixCovers(outer, inner netip.Prefix) bool {
	if outer.Addr().Is4() != inner.Addr().Is4() {
		return false
	}
	return outer.Bits() <= inner.Bits() && outer.Contains(inner.Addr())
}

func prefixesOverlap(a, b netip.Prefix) bool {
	return prefixCovers(a, b) || prefixCovers(b, a)
}

func splitPrefix(p netip.Prefix) (netip.Prefix, netip.Prefix) {
	bits := p.Bits()
	raw := slices.Clone(p.Addr().AsSlice())
	lo := netip.PrefixFrom(p.Addr(), bits+1).Masked()
	raw[bits/8] |= 1 << (7 - uint(bits%8))
	hiAddr, _ := netip.AddrFromSlice(raw)
	hi := netip.PrefixFrom(hiAddr, bits+1).Masked()
	return lo, hi
}

func firstUncoveredPrefix(target netip.Prefix, base []netip.Prefix) (netip.Prefix, bool) {
	target = target.Masked()
	var relevant []netip.Prefix
	for _, bp := range base {
		bp = bp.Masked()
		if !prefixesOverlap(bp, target) {
			continue
		}
		if prefixCovers(bp, target) {
			return netip.Prefix{}, false
		}
		relevant = append(relevant, bp)
	}
	if len(relevant) == 0 {
		return target, true
	}
	lo, hi := splitPrefix(target)
	if w, ok := firstUncoveredPrefix(lo, relevant); ok {
		return w, true
	}
	return firstUncoveredPrefix(hi, relevant)
}

func findIngressWidening(base, head []IngressRule) (IngressRule, netip.Prefix, int, bool) {
	for _, hr := range head {
		var matching []IngressRule
		for _, br := range base {
			if br.Protocol == "all" || br.Protocol == hr.Protocol {
				matching = append(matching, br)
			}
		}
		pts := []int{hr.FromPort, hr.ToPort + 1}
		for _, br := range matching {
			if br.ToPort < hr.FromPort || br.FromPort > hr.ToPort {
				continue
			}
			pts = append(pts, max(hr.FromPort, br.FromPort), min(hr.ToPort, br.ToPort)+1)
		}
		sort.Ints(pts)
		pts = slices.Compact(pts)

		for i := 0; i+1 < len(pts); i++ {
			pLo, pHi := pts[i], pts[i+1]-1
			if pLo > pHi {
				continue
			}
			var prefixes []netip.Prefix
			for _, br := range matching {
				if br.FromPort <= pLo && br.ToPort >= pHi {
					prefixes = append(prefixes, br.Prefix)
				}
			}
			if witness, uncovered := firstUncoveredPrefix(hr.Prefix, prefixes); uncovered {
				return hr, witness, pLo, true
			}
		}
	}
	return IngressRule{}, netip.Prefix{}, 0, false
}

type parsedNetRules struct {
	allow       []IngressRule
	deny        []IngressRule
	unmodeled   []string
	hasNonEmpty bool
}

func parseNetworkResource(resType, addr string, obj map[string]any, st *diffState, side string) parsedNetRules {
	if len(obj) == 0 {
		return parsedNetRules{}
	}
	var out parsedNetRules
	switch resType {
	case "aws_security_group":
		out = parseAWSSecurityGroup(addr, obj)
	case "aws_security_group_rule":
		out = parseAWSSecurityGroupRule(addr, obj)
	case "aws_vpc_security_group_ingress_rule":
		out = parseAWSVPCSecurityGroupIngressRule(addr, obj)
	case "google_compute_firewall":
		out = parseGoogleComputeFirewall(addr, obj)
	case "azurerm_network_security_rule":
		out = parseAzureNSGRule(addr, obj)
	}
	for _, u := range out.unmodeled {
		st.addUnsupported(fmt.Sprintf("%s:%s:%s", u, side, addr), false)
	}
	return out
}

func parseAWSSecurityGroup(addr string, obj map[string]any) parsedNetRules {
	var out parsedNetRules
	ingList, ok := asMapSlice(obj["ingress"])
	if !ok {
		out.unmodeled = append(out.unmodeled, "invalid_ingress_block")
		return out
	}
	for _, blk := range ingList {
		sub := parseAWSSGIngressBlock(addr, blk)
		out.allow = append(out.allow, sub.allow...)
		out.unmodeled = append(out.unmodeled, sub.unmodeled...)
		out.hasNonEmpty = out.hasNonEmpty || sub.hasNonEmpty
	}
	return out
}

func parseAWSSecurityGroupRule(addr string, obj map[string]any) parsedNetRules {
	ruleType, _ := asString(obj["type"])
	if strings.EqualFold(strings.TrimSpace(ruleType), "egress") {
		return parsedNetRules{}
	}
	if ruleType != "" && !strings.EqualFold(strings.TrimSpace(ruleType), "ingress") {
		return parsedNetRules{unmodeled: []string{"unknown_sg_rule_type"}}
	}
	return parseAWSSGIngressBlock(addr, obj)
}

func parseAWSSGIngressBlock(_ string, blk map[string]any) parsedNetRules {
	var out parsedNetRules
	protoRaw, _ := asString(blk["protocol"])
	proto := normalizeProto(protoRaw)
	fromPort, toPort, portOK := extractAWSPorts(proto, blk["from_port"], blk["to_port"])
	if !portOK {
		out.unmodeled = append(out.unmodeled, "invalid_port_range")
		return out
	}

	cidrs4, ok4 := asStringSlice(blk["cidr_blocks"])
	cidrs6, ok6 := asStringSlice(blk["ipv6_cidr_blocks"])
	if !ok4 || !ok6 {
		out.unmodeled = append(out.unmodeled, "invalid_cidr_blocks")
		return out
	}
	for _, raw := range append(slices.Clone(cidrs4), cidrs6...) {
		p, err := netip.ParsePrefix(strings.TrimSpace(raw))
		if err != nil {
			out.unmodeled = append(out.unmodeled, "invalid_cidr:"+raw)
			continue
		}
		out.allow = append(out.allow, IngressRule{
			Protocol: proto,
			FromPort: fromPort,
			ToPort:   toPort,
			Prefix:   p.Masked(),
		})
		out.hasNonEmpty = true
	}

	if selfVal, ok := asBool(blk["self"]); ok && selfVal {
		out.unmodeled = append(out.unmodeled, "sg_self_reference")
	}
	if sgs, ok := asStringSlice(blk["security_groups"]); ok && len(sgs) > 0 {
		out.unmodeled = append(out.unmodeled, "sg_group_reference")
	}
	if pls, ok := asStringSlice(blk["prefix_list_ids"]); ok && len(pls) > 0 {
		out.unmodeled = append(out.unmodeled, "sg_prefix_list_reference")
	}
	if refSG, ok := asString(blk["source_security_group_id"]); ok && strings.TrimSpace(refSG) != "" {
		out.unmodeled = append(out.unmodeled, "sg_source_group_reference")
	}
	return out
}

func parseAWSVPCSecurityGroupIngressRule(_ string, obj map[string]any) parsedNetRules {
	var out parsedNetRules
	protoRaw, _ := asString(obj["ip_protocol"])
	proto := normalizeProto(protoRaw)
	fromPort, toPort, portOK := extractAWSPorts(proto, obj["from_port"], obj["to_port"])
	if !portOK {
		out.unmodeled = append(out.unmodeled, "invalid_port_range")
		return out
	}
	for _, key := range []string{"cidr_ipv4", "cidr_ipv6"} {
		if raw, ok := asString(obj[key]); ok && strings.TrimSpace(raw) != "" {
			p, err := netip.ParsePrefix(strings.TrimSpace(raw))
			if err != nil {
				out.unmodeled = append(out.unmodeled, "invalid_cidr:"+raw)
				continue
			}
			out.allow = append(out.allow, IngressRule{
				Protocol: proto,
				FromPort: fromPort,
				ToPort:   toPort,
				Prefix:   p.Masked(),
			})
			out.hasNonEmpty = true
		}
	}
	if refSG, ok := asString(obj["referenced_security_group_id"]); ok && strings.TrimSpace(refSG) != "" {
		out.unmodeled = append(out.unmodeled, "sg_group_reference")
	}
	if pl, ok := asString(obj["prefix_list_id"]); ok && strings.TrimSpace(pl) != "" {
		out.unmodeled = append(out.unmodeled, "sg_prefix_list_reference")
	}
	return out
}

func extractAWSPorts(proto string, fromRaw, toRaw any) (int, int, bool) {
	if proto == "all" {
		if fromRaw == nil && toRaw == nil {
			return 0, 65535, true
		}
		f, fOK := asInt(fromRaw)
		t, tOK := asInt(toRaw)
		if !fOK || !tOK {
			return 0, 0, false
		}
		if (f <= 0 && t <= 0) || (f == 0 && t == 65535) {
			return 0, 65535, true
		}
		if f < 0 || t < f || t > 65535 {
			return 0, 0, false
		}
		return f, t, true
	}
	f, fOK := asInt(fromRaw)
	t, tOK := asInt(toRaw)
	if !fOK || !tOK {
		return 0, 0, false
	}
	if f < 0 || t < 0 {
		// ICMP/ICMPv6 type/code wildcards use -1.
		return 0, 65535, true
	}
	if f > t || t > 65535 {
		return 0, 0, false
	}
	return f, t, true
}

func parseGoogleComputeFirewall(_ string, obj map[string]any) parsedNetRules {
	var out parsedNetRules
	dir, _ := asString(obj["direction"])
	if strings.EqualFold(strings.TrimSpace(dir), "EGRESS") {
		return out
	}
	if disabled, ok := asBool(obj["disabled"]); ok && disabled {
		return out
	}
	ranges, ok := asStringSlice(obj["source_ranges"])
	if !ok {
		out.unmodeled = append(out.unmodeled, "invalid_source_ranges")
		return out
	}
	var prefixes []netip.Prefix
	for _, r := range ranges {
		p, err := netip.ParsePrefix(strings.TrimSpace(r))
		if err != nil {
			out.unmodeled = append(out.unmodeled, "invalid_cidr:"+r)
			continue
		}
		prefixes = append(prefixes, p.Masked())
	}
	if tags, ok := asStringSlice(obj["source_tags"]); ok && len(tags) > 0 {
		out.unmodeled = append(out.unmodeled, "gcp_source_tags")
	}
	if sas, ok := asStringSlice(obj["source_service_accounts"]); ok && len(sas) > 0 {
		out.unmodeled = append(out.unmodeled, "gcp_source_service_accounts")
	}
	parseBlock := func(raw any, isDeny bool) {
		blocks, bOK := asMapSlice(raw)
		if !bOK {
			out.unmodeled = append(out.unmodeled, "invalid_firewall_block")
			return
		}
		for _, blk := range blocks {
			protoRaw, _ := asString(blk["protocol"])
			proto := normalizeProto(protoRaw)
			ports, pOK := asStringSlice(blk["ports"])
			if !pOK {
				out.unmodeled = append(out.unmodeled, "invalid_firewall_ports")
				continue
			}
			portRanges, prOK := parsePortTokenList(ports)
			if !prOK {
				out.unmodeled = append(out.unmodeled, "invalid_firewall_port_range")
				continue
			}
			for _, pr := range portRanges {
				for _, pfx := range prefixes {
					rule := IngressRule{Protocol: proto, FromPort: pr[0], ToPort: pr[1], Prefix: pfx}
					if isDeny {
						out.deny = append(out.deny, rule)
					} else {
						out.allow = append(out.allow, rule)
					}
					out.hasNonEmpty = true
				}
			}
		}
	}
	parseBlock(obj["allow"], false)
	parseBlock(obj["deny"], true)
	return out
}

func parseAzureNSGRule(_ string, obj map[string]any) parsedNetRules {
	var out parsedNetRules
	dir, _ := asString(obj["direction"])
	if !strings.EqualFold(strings.TrimSpace(dir), "Inbound") {
		return out
	}
	access, _ := asString(obj["access"])
	isDeny := strings.EqualFold(strings.TrimSpace(access), "Deny")
	if !isDeny && !strings.EqualFold(strings.TrimSpace(access), "Allow") {
		out.unmodeled = append(out.unmodeled, "unknown_nsg_access")
		return out
	}
	protoRaw, _ := asString(obj["protocol"])
	proto := normalizeProto(protoRaw)

	var rawPrefixes []string
	if single, ok := asString(obj["source_address_prefix"]); ok && strings.TrimSpace(single) != "" {
		rawPrefixes = append(rawPrefixes, strings.TrimSpace(single))
	}
	if multi, ok := asStringSlice(obj["source_address_prefixes"]); ok {
		rawPrefixes = append(rawPrefixes, multi...)
	}
	var prefixes []netip.Prefix
	for _, raw := range rawPrefixes {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if raw == "*" || strings.EqualFold(raw, "Any") {
			prefixes = append(prefixes, netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0"))
			continue
		}
		p, err := netip.ParsePrefix(raw)
		if err != nil {
			out.unmodeled = append(out.unmodeled, "azure_service_tag:"+raw)
			continue
		}
		prefixes = append(prefixes, p.Masked())
	}

	var rawPorts []string
	if single, ok := asString(obj["destination_port_range"]); ok && strings.TrimSpace(single) != "" {
		rawPorts = append(rawPorts, strings.TrimSpace(single))
	}
	if multi, ok := asStringSlice(obj["destination_port_ranges"]); ok {
		rawPorts = append(rawPorts, multi...)
	}
	portRanges, prOK := parsePortTokenList(rawPorts)
	if !prOK {
		out.unmodeled = append(out.unmodeled, "invalid_nsg_port_range")
		return out
	}
	for _, pr := range portRanges {
		for _, pfx := range prefixes {
			rule := IngressRule{Protocol: proto, FromPort: pr[0], ToPort: pr[1], Prefix: pfx}
			if isDeny {
				out.deny = append(out.deny, rule)
			} else {
				out.allow = append(out.allow, rule)
			}
			out.hasNonEmpty = true
		}
	}
	return out
}

func parsePortTokenList(tokens []string) ([][2]int, bool) {
	if len(tokens) == 0 {
		return [][2]int{{0, 65535}}, true
	}
	out := make([][2]int, 0, len(tokens))
	for _, raw := range tokens {
		tok := strings.TrimSpace(raw)
		if tok == "" || tok == "*" || strings.EqualFold(tok, "all") {
			out = append(out, [2]int{0, 65535})
			continue
		}
		if loStr, hiStr, ok := strings.Cut(tok, "-"); ok {
			lo, errLo := strconv.Atoi(strings.TrimSpace(loStr))
			hi, errHi := strconv.Atoi(strings.TrimSpace(hiStr))
			if errLo != nil || errHi != nil || lo < 0 || hi > 65535 || lo > hi {
				return nil, false
			}
			out = append(out, [2]int{lo, hi})
			continue
		}
		p, err := strconv.Atoi(tok)
		if err != nil || p < 0 || p > 65535 {
			return nil, false
		}
		out = append(out, [2]int{p, p})
	}
	return out, true
}

func securityGroupUnknownAttrs(resType string) []string {
	switch resType {
	case "aws_security_group":
		return []string{"ingress"}
	case "aws_security_group_rule":
		return []string{"type", "protocol", "from_port", "to_port", "cidr_blocks", "ipv6_cidr_blocks", "self", "security_groups", "prefix_list_ids", "source_security_group_id"}
	case "aws_vpc_security_group_ingress_rule":
		return []string{"ip_protocol", "from_port", "to_port", "cidr_ipv4", "cidr_ipv6", "referenced_security_group_id", "prefix_list_id"}
	case "google_compute_firewall":
		return []string{"direction", "disabled", "source_ranges", "source_tags", "source_service_accounts", "allow", "deny", "priority"}
	case "azurerm_network_security_rule":
		return []string{"direction", "access", "protocol", "source_address_prefix", "source_address_prefixes", "destination_port_range", "destination_port_ranges", "priority"}
	default:
		return nil
	}
}

func compareNetworkResource(pair resourcePair, st *diffState) {
	attrs := securityGroupUnknownAttrs(pair.Type)
	collectSecurityUnknowns(pair.Type, pair.Address, "head", pair.AfterUnknown, attrs, st)
	collectSecurityUnknowns(pair.Type, pair.Address, "base", pair.BaseUnknown, attrs, st)

	base := parseNetworkResource(pair.Type, pair.Address, pair.Before, st, "base")
	head := parseNetworkResource(pair.Type, pair.Address, pair.After, st, "head")

	if rule, witnessCIDR, port, widened := findIngressWidening(base.allow, head.allow); widened {
		summary := fmt.Sprintf("ingress widened on %s: %s port %d from %s is not covered by base", pair.Address, rule.Protocol, port, witnessCIDR)
		ce := &model.Counterexample{
			ObligationID: st.obligationID,
			Summary:      summary,
			Input: map[string]any{
				"resource": pair.Address,
				"protocol": rule.Protocol,
				"port":     port,
				"cidr":     witnessCIDR.String(),
			},
			BaseResult:              "denied",
			HeadResult:              "allowed",
			ReproducibleInEvaluator: true,
		}
		st.addRegression(Regression{
			Resource:  pair.Address,
			Type:      pair.Type,
			Category:  "network_ingress",
			Attribute: "ingress",
			BaseValue: "denied",
			HeadValue: fmt.Sprintf("allow %s/%d from %s", rule.Protocol, port, witnessCIDR),
			Summary:   summary,
		}, ce)
		return
	}

	// Removing or narrowing a firewall Deny rule widens effective access.
	if rule, witnessCIDR, port, narrowed := findIngressWidening(head.deny, base.deny); narrowed {
		summary := fmt.Sprintf("ingress deny removed or narrowed on %s: %s port %d from %s no longer denied", pair.Address, rule.Protocol, port, witnessCIDR)
		ce := &model.Counterexample{
			ObligationID: st.obligationID,
			Summary:      summary,
			Input: map[string]any{
				"resource": pair.Address,
				"protocol": rule.Protocol,
				"port":     port,
				"cidr":     witnessCIDR.String(),
			},
			BaseResult:              "denied",
			HeadResult:              "allowed",
			ReproducibleInEvaluator: true,
		}
		st.addRegression(Regression{
			Resource:  pair.Address,
			Type:      pair.Type,
			Category:  "network_ingress",
			Attribute: "deny",
			BaseValue: fmt.Sprintf("deny %s/%d from %s", rule.Protocol, port, witnessCIDR),
			HeadValue: "not denied",
			Summary:   summary,
		}, ce)
	}
}
