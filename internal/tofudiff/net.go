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
// inclusive port range (or ICMP type/code when IsICMP is true), and masked IP prefix.
// IgnorePorts is true only for providers/protocols where ports do not apply (e.g. AWS -1).
type IngressRule struct {
	Protocol    string
	IgnorePorts bool
	FromPort    int
	ToPort      int
	IsICMP      bool
	ICMPType    int
	ICMPCode    int
	Prefix      netip.Prefix
}

// AllowsIngress evaluates whether rules permit traffic matching (proto, port, ip).
// For ICMP/ICMPv6, port is matched against ICMPType (-1 matches any type).
// It provides the executable evaluator backing ReproducibleInEvaluator counterexamples.
func AllowsIngress(rules []IngressRule, proto string, port int, ip netip.Addr) bool {
	normProto := normalizeProto(proto)
	for _, r := range rules {
		if r.Protocol != "all" && r.Protocol != normProto {
			continue
		}
		switch {
		case r.IgnorePorts:
		case r.IsICMP:
			if r.ICMPType != -1 && r.ICMPType != port {
				continue
			}
		default:
			if port < r.FromPort || port > r.ToPort {
				continue
			}
		}
		if r.Prefix.Contains(ip) {
			return true
		}
	}
	return false
}

// AllowsICMP evaluates whether rules permit ICMP/ICMPv6 traffic matching (proto, icmpType, icmpCode, ip).
func AllowsICMP(rules []IngressRule, proto string, icmpType, icmpCode int, ip netip.Addr) bool {
	normProto := normalizeProto(proto)
	for _, r := range rules {
		if r.Protocol != "all" && r.Protocol != normProto {
			continue
		}
		if r.IsICMP {
			if r.ICMPType != -1 && r.ICMPType != icmpType {
				continue
			}
			if r.ICMPCode != -1 && r.ICMPCode != icmpCode {
				continue
			}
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
	byProto := make(map[string][]IngressRule)
	var allRules []IngressRule
	for _, br := range base {
		if br.Protocol == "all" {
			allRules = append(allRules, br)
			continue
		}
		byProto[br.Protocol] = append(byProto[br.Protocol], br)
	}
	for _, hr := range head {
		var matching []IngressRule
		if hr.Protocol == "all" {
			matching = allRules
		} else {
			specific := byProto[hr.Protocol]
			matching = make([]IngressRule, 0, len(allRules)+len(specific))
			matching = append(matching, allRules...)
			matching = append(matching, specific...)
		}
		if hr.IsICMP {
			types := icmpCandidateValues(hr.ICMPType, matching, true)
			codes := icmpCandidateValues(hr.ICMPCode, matching, false)
			for _, tVal := range types {
				for _, cVal := range codes {
					var prefixes []netip.Prefix
					for _, br := range matching {
						if br.IgnorePorts ||
							(br.IsICMP && (br.ICMPType == -1 || br.ICMPType == tVal) && (br.ICMPCode == -1 || br.ICMPCode == cVal)) {
							prefixes = append(prefixes, br.Prefix)
						}
					}
					if witness, uncovered := firstUncoveredPrefix(hr.Prefix, prefixes); uncovered {
						wRule := hr
						wRule.ICMPType = tVal
						wRule.ICMPCode = cVal
						return wRule, witness, tVal, true
					}
				}
			}
			continue
		}
		pts := []int{hr.FromPort, hr.ToPort + 1}
		for _, br := range matching {
			if br.IsICMP && !br.IgnorePorts {
				continue
			}
			if br.IgnorePorts {
				continue
			}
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
				if br.IgnorePorts || (!br.IsICMP && br.FromPort <= pLo && br.ToPort >= pHi) {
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

// icmpCandidateValues returns a minimal finite witness set covering an ICMP type or code
// value (-1 = wildcard 0..255): if wild, include any specific base value plus the first
// value in 0..255 not explicitly constrained by base.
func icmpCandidateValues(headVal int, base []IngressRule, isType bool) []int {
	if headVal != -1 {
		return []int{headVal}
	}
	used := make(map[int]bool)
	for _, br := range base {
		if br.Protocol == "all" || !br.IsICMP {
			continue
		}
		v := br.ICMPCode
		if isType {
			v = br.ICMPType
		}
		if v >= 0 && v <= 255 {
			used[v] = true
		}
	}
	out := make([]int, 0, len(used)+1)
	for v := range used {
		out = append(out, v)
	}
	for v := range 256 {
		if !used[v] {
			out = append(out, v)
			break
		}
	}
	sort.Ints(out)
	return out
}

type parsedNetRules struct {
	allow          []IngressRule
	deny           []IngressRule
	unmodeled      []string
	budgetExceeded bool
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
	isICMP := proto == "icmp" || proto == "icmpv6"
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
		rule := IngressRule{
			Protocol:    proto,
			IgnorePorts: proto == "all",
			FromPort:    fromPort,
			ToPort:      toPort,
			Prefix:      p.Masked(),
		}
		if isICMP {
			rule.IsICMP = true
			rule.ICMPType = fromPort
			rule.ICMPCode = toPort
		}
		out.allow = append(out.allow, rule)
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
	isICMP := proto == "icmp" || proto == "icmpv6"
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
			rule := IngressRule{
				Protocol:    proto,
				IgnorePorts: proto == "all",
				FromPort:    fromPort,
				ToPort:      toPort,
				Prefix:      p.Masked(),
			}
			if isICMP {
				rule.IsICMP = true
				rule.ICMPType = fromPort
				rule.ICMPCode = toPort
			}
			out.allow = append(out.allow, rule)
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
		// Protocol -1 / all applies across all ports regardless of from_port/to_port.
		return 0, 65535, true
	}
	if proto == "icmp" || proto == "icmpv6" {
		icmpType := -1
		icmpCode := -1
		if fromRaw != nil {
			f, fOK := asInt(fromRaw)
			if !fOK || f < -1 || f > 255 {
				return 0, 0, false
			}
			icmpType = f
		}
		if toRaw != nil {
			t, tOK := asInt(toRaw)
			if !tOK || t < -1 || t > 255 {
				return 0, 0, false
			}
			icmpCode = t
		}
		return icmpType, icmpCode, true
	}
	f, fOK := asInt(fromRaw)
	t, tOK := asInt(toRaw)
	if !fOK || !tOK {
		return 0, 0, false
	}
	if f < 0 || t < 0 || f > t || t > 65535 {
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
					rule := IngressRule{Protocol: proto, IgnorePorts: proto == "all", FromPort: pr[0], ToPort: pr[1], Prefix: pfx}
					if isDeny {
						if len(out.deny) >= MaxIngressRulesPerResource {
							out.budgetExceeded = true
							return
						}
						out.deny = append(out.deny, rule)
					} else {
						if len(out.allow) >= MaxIngressRulesPerResource {
							out.budgetExceeded = true
							return
						}
						out.allow = append(out.allow, rule)
					}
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

	if sasgs, ok := asStringSlice(obj["source_application_security_group_ids"]); ok && len(sasgs) > 0 {
		out.unmodeled = append(out.unmodeled, "nsg_asg_scoped")
	}
	if dasgs, ok := asStringSlice(obj["destination_application_security_group_ids"]); ok && len(dasgs) > 0 {
		out.unmodeled = append(out.unmodeled, "nsg_asg_scoped")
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
				if len(out.deny) >= MaxIngressRulesPerResource {
					out.budgetExceeded = true
					return out
				}
				out.deny = append(out.deny, rule)
			} else {
				if len(out.allow) >= MaxIngressRulesPerResource {
					out.budgetExceeded = true
					return out
				}
				out.allow = append(out.allow, rule)
			}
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
		return []string{"ingress", "vpc_id"}
	case "aws_security_group_rule":
		return []string{"type", "protocol", "from_port", "to_port", "cidr_blocks", "ipv6_cidr_blocks", "self", "security_groups", "prefix_list_ids", "source_security_group_id", "security_group_id"}
	case "aws_vpc_security_group_ingress_rule":
		return []string{"ip_protocol", "from_port", "to_port", "cidr_ipv4", "cidr_ipv6", "referenced_security_group_id", "prefix_list_id", "security_group_id"}
	case "google_compute_firewall":
		return []string{"direction", "disabled", "source_ranges", "source_tags", "source_service_accounts", "target_tags", "target_service_accounts", "network", "allow", "deny", "priority"}
	case "azurerm_network_security_rule":
		return []string{"direction", "access", "protocol", "source_address_prefix", "source_address_prefixes", "destination_address_prefix", "destination_address_prefixes", "source_port_range", "source_port_ranges", "destination_port_range", "destination_port_ranges", "destination_application_security_group_ids", "source_application_security_group_ids", "network_security_group_name", "priority"}
	default:
		return nil
	}
}

func checkChangedSelectors(pair resourcePair, attrs []string, prefix string, st *diffState) {
	if len(pair.Before) == 0 || len(pair.After) == 0 {
		return
	}
	for _, attr := range attrs {
		bVal, hasB := pair.Before[attr]
		hVal, hasH := pair.After[attr]
		if !hasB && !hasH {
			continue
		}
		if hasUnknownAttr(pair.AfterUnknown, attr) || hasUnknownAttr(pair.BaseUnknown, attr) {
			continue
		}
		if !jsonEqualCanonical(bVal, hVal) {
			st.addUnsupported(fmt.Sprintf("%s:%s:%s", prefix, attr, pair.Address), false)
		}
	}
}

func compareNetworkResource(pair resourcePair, st *diffState) {
	attrs := securityGroupUnknownAttrs(pair.Type)
	collectSecurityUnknowns(pair.Address, "head", pair.AfterUnknown, attrs, st)
	collectSecurityUnknowns(pair.Address, "base", pair.BaseUnknown, attrs, st)

	// Fail closed when egress rules change or are unknown instead of ignoring them silently.
	switch pair.Type {
	case "aws_security_group":
		if hasUnknownAttr(pair.AfterUnknown, "egress") || hasUnknownAttr(pair.BaseUnknown, "egress") {
			st.addUnsupported("egress_rules_unmodeled:"+pair.Address, true)
		} else if !jsonEqualCanonical(pair.Before["egress"], pair.After["egress"]) {
			st.addUnsupported("egress_rules_unmodeled:"+pair.Address, false)
		}
		checkChangedSelectors(pair, []string{"vpc_id"}, "sg_selector_changed", st)
	case "aws_security_group_rule":
		bType, _ := asString(pair.Before["type"])
		hType, _ := asString(pair.After["type"])
		if (strings.EqualFold(strings.TrimSpace(bType), "egress") || strings.EqualFold(strings.TrimSpace(hType), "egress")) && resourceChanged(pair) {
			st.addUnsupported("egress_rules_unmodeled:"+pair.Address, false)
		}
		checkChangedSelectors(pair, []string{"security_group_id"}, "sg_selector_changed", st)
	case "aws_vpc_security_group_ingress_rule":
		checkChangedSelectors(pair, []string{"security_group_id"}, "sg_selector_changed", st)
	case "google_compute_firewall":
		bDir, _ := asString(pair.Before["direction"])
		hDir, _ := asString(pair.After["direction"])
		if (strings.EqualFold(strings.TrimSpace(bDir), "EGRESS") || strings.EqualFold(strings.TrimSpace(hDir), "EGRESS")) && resourceChanged(pair) {
			st.addUnsupported("egress_rules_unmodeled:"+pair.Address, false)
		}
		checkChangedSelectors(pair, []string{"target_tags", "source_tags", "target_service_accounts", "source_service_accounts", "network", "direction", "priority"}, "firewall_selector_changed", st)
	case "azurerm_network_security_rule":
		bDir, _ := asString(pair.Before["direction"])
		hDir, _ := asString(pair.After["direction"])
		if (strings.EqualFold(strings.TrimSpace(bDir), "Outbound") || strings.EqualFold(strings.TrimSpace(hDir), "Outbound")) && resourceChanged(pair) {
			st.addUnsupported("egress_rules_unmodeled:"+pair.Address, false)
		}
		checkChangedSelectors(pair, []string{"direction", "priority", "network_security_group_name", "destination_address_prefix", "destination_address_prefixes", "source_port_range", "source_port_ranges", "destination_application_security_group_ids", "source_application_security_group_ids"}, "nsg_selector_changed", st)
	}

	baseUnk := hasAnyMatchingUnknown(pair.BaseUnknown, attrs)
	headUnk := hasAnyMatchingUnknown(pair.AfterUnknown, attrs)

	base := parseNetworkResource(pair.Type, pair.Address, pair.Before, st, "base")
	head := parseNetworkResource(pair.Type, pair.Address, pair.After, st, "head")

	ruleCount := len(base.allow) + len(head.allow) + len(base.deny) + len(head.deny)
	if base.budgetExceeded ||
		head.budgetExceeded ||
		len(base.allow) > MaxIngressRulesPerResource ||
		len(head.allow) > MaxIngressRulesPerResource ||
		len(base.deny) > MaxIngressRulesPerResource ||
		len(head.deny) > MaxIngressRulesPerResource ||
		st.totalIngressRules+ruleCount > MaxTotalIngressRules {
		st.budgetExceeded = true
		st.addUnsupported("ingress_rule_limit_exceeded:"+pair.Address, false)
		return
	}
	st.totalIngressRules += ruleCount

	// Do not fabricate widening or deny-removal counterexamples when the side whose
	// missing rules would trigger the witness has security-relevant unknown attributes.
	if !baseUnk && !headUnk {
		if rule, witnessCIDR, port, widened := findIngressWidening(base.allow, head.allow); widened {
			input := map[string]any{
				"resource": pair.Address,
				"protocol": rule.Protocol,
				"port":     port,
				"cidr":     witnessCIDR.String(),
			}
			summary := fmt.Sprintf("ingress widened on %s: %s port %d from %s is not covered by base", pair.Address, rule.Protocol, port, witnessCIDR)
			if rule.IsICMP {
				input["icmp_type"] = rule.ICMPType
				input["icmp_code"] = rule.ICMPCode
				summary = fmt.Sprintf("ingress widened on %s: %s type %d code %d from %s is not covered by base", pair.Address, rule.Protocol, rule.ICMPType, rule.ICMPCode, witnessCIDR)
			}
			ce := &model.Counterexample{
				ObligationID:            st.obligationID,
				Summary:                 summary,
				Input:                   input,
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
			input := map[string]any{
				"resource": pair.Address,
				"protocol": rule.Protocol,
				"port":     port,
				"cidr":     witnessCIDR.String(),
			}
			summary := fmt.Sprintf("ingress deny removed or narrowed on %s: %s port %d from %s no longer denied", pair.Address, rule.Protocol, port, witnessCIDR)
			if rule.IsICMP {
				input["icmp_type"] = rule.ICMPType
				input["icmp_code"] = rule.ICMPCode
				summary = fmt.Sprintf("ingress deny removed or narrowed on %s: %s type %d code %d from %s no longer denied", pair.Address, rule.Protocol, rule.ICMPType, rule.ICMPCode, witnessCIDR)
			}
			ce := &model.Counterexample{
				ObligationID:            st.obligationID,
				Summary:                 summary,
				Input:                   input,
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
}

func hasAnyMatchingUnknown(unknown map[string]any, attrs []string) bool {
	if len(unknown) == 0 {
		return false
	}
	for _, a := range attrs {
		if valueHasTrueLeaf(unknown[a]) {
			return true
		}
	}
	return false
}
