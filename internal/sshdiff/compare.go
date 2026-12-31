package sshdiff

import (
	"fmt"
	"math"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

// CompareEffectiveModels verifies semantic non-regression (head ⊆ base) over all modeled
// sshd effective capability lattices, security guards, numeric limits, and cryptographic
// algorithm sets.
func CompareEffectiveModels(base, head EffectiveModel, pol policy.Policy, opts CompareOptions) CompareResult {
	res := compareEffectiveModels(base, head, pol, opts)
	res.RepairHints = repairHints(res.Outcome, res.ReasonCode, &RangeOptions{
		RelPath: "sshd_config", Policy: pol, StrictAlgorithmSubset: opts.StrictAlgorithmSubset, ObligationID: opts.ObligationID,
	})
	return res
}

func repairHints(outcome model.CheckOutcome, reason model.ReasonCode, opts *RangeOptions) model.RepairHints {
	if outcome.IsSatisfied() {
		return model.RepairHints{}
	}
	cmd := model.ProofCommand{Name: "sshd-diff", Path: opts.RepoRoot, Base: opts.BaseSHA, Head: opts.HeadSHA, ObligationID: opts.ObligationID}
	args := []string{"--config", opts.RelPath}
	if opts.StrictAlgorithmSubset {
		args = append(args, "--strict-alg-subset")
	}
	if opts.MatchContext != "" {
		args = append(args, "--match-context", opts.MatchContext)
	}
	if profile := opts.Policy.Profile; profile != "" && profile != policy.ProfileNSAHybrid2026 {
		args = append(args, "--policy", string(profile))
	}
	h := model.RepairHints{Verify: cmd.Rerun(args...), Triage: model.TriageSolverUnknown}
	switch {
	case outcome == model.OutcomeDisproven:
		h.Triage = model.TriageReachableViolation
		h.Fix = "Restore the base value of each regressed directive in the matching sshd configuration."
		h.Breaks = "Clients using the added capability may lose access."
	case reason == model.ReasonCheckerUnavailable:
		h.Fix = "Put a compatible sshd on PATH to render both configurations."
		h.Breaks = "Different OpenSSH versions may apply different defaults."
	default:
		h.Fix = "Check both configs, their Include paths and the selected Match context."
		h.Breaks = "One Match context may leave other users unchecked."
	}
	return h
}

func compareEffectiveModels(base, head EffectiveModel, pol policy.Policy, opts CompareOptions) CompareResult {
	obligationID := strings.TrimSpace(opts.ObligationID)
	if obligationID == "" {
		obligationID = DefaultObligationID
	}

	normPol := ensureEffectivePolicy(pol)

	normBase, err := validateAndNormalizeModel("base", base)
	if err != nil {
		return CompareResult{
			Outcome:    model.OutcomeUnknown,
			ReasonCode: model.ReasonUnsupportedSemantics,
			Summary:    err.Error(),
		}
	}
	normHead, err := validateAndNormalizeModel("head", head)
	if err != nil {
		return CompareResult{
			Outcome:    model.OutcomeUnknown,
			ReasonCode: model.ReasonUnsupportedSemantics,
			Summary:    err.Error(),
		}
	}

	var regressions []Regression
	var additions []AuthorizedAddition

	// Evaluate all 20 modeled directives in deterministic lexicographical directive order.
	// 1. allowagentforwarding
	checkBoolAllow("allowagentforwarding", "yes", normBase.AllowAgentForwarding, normHead.AllowAgentForwarding, &regressions)

	// 2. allowtcpforwarding
	checkAllowTCPForwarding(normBase.AllowTCPForwarding, normHead.AllowTCPForwarding, &regressions)

	// 3. casignaturealgorithms
	checkAlgorithmSet(
		"casignaturealgorithms",
		normBase.CASignatureAlgorithms,
		normHead.CASignatureAlgorithms,
		opts.StrictAlgorithmSubset,
		func(algs []string) (bool, string) {
			return hasLostSSHMLDSA(normBase.CASignatureAlgorithms, algs, func(tok string) bool {
				return isAuthorizedCASigAddition(tok, normPol)
			}, "post-quantum ML-DSA CA signature")
		},
		func(tok string) bool { return isAuthorizedCASigAddition(tok, normPol) },
		&regressions,
		&additions,
	)

	// 4. ciphers
	checkAlgorithmSet(
		"ciphers",
		normBase.Ciphers,
		normHead.Ciphers,
		opts.StrictAlgorithmSubset,
		nil,
		func(tok string) bool { return isAuthorizedStrongCipher(tok, normPol) },
		&regressions,
		&additions,
	)

	// 5. gatewayports
	checkGatewayPorts(normBase.GatewayPorts, normHead.GatewayPorts, &regressions)

	// 6. hostkeyalgorithms
	checkAlgorithmSet(
		"hostkeyalgorithms",
		normBase.HostKeyAlgorithms,
		normHead.HostKeyAlgorithms,
		opts.StrictAlgorithmSubset,
		func(algs []string) (bool, string) {
			return hasLostSSHMLDSA(normBase.HostKeyAlgorithms, algs, func(tok string) bool {
				return isAuthorizedHostKeyAddition(tok, normPol)
			}, "post-quantum host key")
		},
		func(tok string) bool { return isAuthorizedHostKeyAddition(tok, normPol) },
		&regressions,
		&additions,
	)

	// 7. kbdinteractiveauthentication
	checkBoolAllow("kbdinteractiveauthentication", "yes", normBase.KbdInteractiveAuthentication, normHead.KbdInteractiveAuthentication, &regressions)

	// 8. kexalgorithms
	checkAlgorithmSet(
		"kexalgorithms",
		normBase.KexAlgorithms,
		normHead.KexAlgorithms,
		opts.StrictAlgorithmSubset,
		func(algs []string) (bool, string) {
			return hasLostMLKEM(normBase.KexAlgorithms, algs, normPol)
		},
		func(tok string) bool { return isAuthorizedMLKEMAddition(tok, normPol) },
		&regressions,
		&additions,
	)

	// 9. logingracetime (OpenSSH default 120; 0 means unlimited = math.MaxInt)
	checkNumericLimit("logingracetime", 120, true, normBase.LoginGraceTime, normHead.LoginGraceTime, &regressions)

	// 10. macs
	checkAlgorithmSet(
		"macs",
		normBase.MACs,
		normHead.MACs,
		opts.StrictAlgorithmSubset,
		nil,
		func(tok string) bool { return isAuthorizedStrongMAC(tok, normPol) },
		&regressions,
		&additions,
	)

	// 11. maxauthtries (OpenSSH default 6; 0 permits 0 failed auth attempts — strictest)
	checkNumericLimit("maxauthtries", 6, false, normBase.MaxAuthTries, normHead.MaxAuthTries, &regressions)

	// 12. maxsessions (OpenSSH default 10; 0 disables all shell/login/SFTP sessions — strictest)
	checkNumericLimit("maxsessions", 10, false, normBase.MaxSessions, normHead.MaxSessions, &regressions)

	// 13. passwordauthentication
	checkBoolAllow("passwordauthentication", "yes", normBase.PasswordAuthentication, normHead.PasswordAuthentication, &regressions)

	// 14. permitemptypasswords
	checkBoolAllow("permitemptypasswords", "no", normBase.PermitEmptyPasswords, normHead.PermitEmptyPasswords, &regressions)

	// 15. permitrootlogin
	checkPermitRootLogin(normBase.PermitRootLogin, normHead.PermitRootLogin, &regressions)

	// 16. permituserenvironment
	checkPermitUserEnvironment(normBase.PermitUserEnvironment, normHead.PermitUserEnvironment, &regressions)

	// 17. pubkeyacceptedalgorithms
	checkAlgorithmSet(
		"pubkeyacceptedalgorithms",
		normBase.PubkeyAcceptedAlgorithms,
		normHead.PubkeyAcceptedAlgorithms,
		opts.StrictAlgorithmSubset,
		func(algs []string) (bool, string) {
			return hasLostSSHMLDSA(normBase.PubkeyAcceptedAlgorithms, algs, func(tok string) bool {
				return isAuthorizedPubkeyAddition(tok, normPol)
			}, "post-quantum user public-key")
		},
		func(tok string) bool { return isAuthorizedPubkeyAddition(tok, normPol) },
		&regressions,
		&additions,
	)

	// 18. strictmodes (inverted security guard: default yes; yes -> no is a regression)
	checkStrictModes(normBase.StrictModes, normHead.StrictModes, &regressions)

	// 19. warnweakcrypto (inverted security guard: default yes; yes -> no-pq-kex / no is a regression)
	checkWarnWeakCrypto(normBase.WarnWeakCrypto, normHead.WarnWeakCrypto, &regressions)

	// 20. x11forwarding
	checkBoolAllow("x11forwarding", "no", normBase.X11Forwarding, normHead.X11Forwarding, &regressions)

	var unsupported []string
	unmodeledKeys := make(map[string]struct{}, len(normBase.Unmodeled)+len(normHead.Unmodeled))
	for k := range normBase.Unmodeled {
		unmodeledKeys[k] = struct{}{}
	}
	for k := range normHead.Unmodeled {
		unmodeledKeys[k] = struct{}{}
	}
	for k := range unmodeledKeys {
		if !slices.Equal(normBase.Unmodeled[k], normHead.Unmodeled[k]) {
			unsupported = append(unsupported, "unmodeled_directive_changed:"+k)
		}
	}
	sort.Strings(unsupported)
	unsupported = slices.Compact(unsupported)

	sort.Slice(regressions, func(i, j int) bool {
		if regressions[i].Directive != regressions[j].Directive {
			return regressions[i].Directive < regressions[j].Directive
		}
		if regressions[i].Kind != regressions[j].Kind {
			return regressions[i].Kind < regressions[j].Kind
		}
		return regressions[i].Summary < regressions[j].Summary
	})
	sort.Slice(additions, func(i, j int) bool {
		return additions[i].Directive < additions[j].Directive
	})

	if len(regressions) > 0 {
		first := regressions[0]
		input := map[string]any{
			"directive": first.Directive,
			"kind":      first.Kind,
		}
		if len(first.Added) > 0 {
			input["added"] = slices.Clone(first.Added)
		}
		if len(first.Removed) > 0 {
			input["removed"] = slices.Clone(first.Removed)
		}
		ce := &model.Counterexample{
			ObligationID:            obligationID,
			Summary:                 first.Summary,
			Input:                   input,
			BaseResult:              first.BaseValue,
			HeadResult:              first.HeadValue,
			ReproducibleInEvaluator: true,
		}
		return CompareResult{
			Outcome:             model.OutcomeDisproven,
			ReasonCode:          model.ReasonCounterexampleFound,
			Summary:             first.Summary,
			Regressions:         regressions,
			AuthorizedAdditions: additions,
			Counterexample:      ce,
			Unsupported:         unsupported,
		}
	}

	if len(unsupported) > 0 {
		return CompareResult{
			Outcome:             model.OutcomeUnknown,
			ReasonCode:          model.ReasonIncompleteInputs,
			Summary:             fmt.Sprintf("effective non-regression unproven: %d unmodeled directive(s) changed (%s)", len(unsupported), strings.Join(unsupported, ", ")),
			AuthorizedAdditions: additions,
			Unsupported:         unsupported,
		}
	}

	return CompareResult{
		Outcome:             model.OutcomeProven,
		ReasonCode:          model.ReasonNone,
		Summary:             "head effective sshd configuration satisfies non-regression relative to base (H ⊆ B)",
		AuthorizedAdditions: additions,
	}
}

func ensureEffectivePolicy(pol policy.Policy) policy.Policy {
	if pol.Profile == "" && pol.MinPQCKEMLevel == 0 && pol.MinPQCSigLevel == 0 && pol.MinRSABits == 0 {
		defPol, err := policy.Default("")
		if err == nil {
			defPol.Pack = pol.Pack
			defPol.ExtraPacks = slices.Clone(pol.ExtraPacks)
			return defPol
		}
	}
	return pol
}

func validateAndNormalizeModel(side string, m EffectiveModel) (EffectiveModel, error) {
	var out EffectiveModel
	var err error

	if out.KexAlgorithms, err = normalizeSliceOrEmpty("kexalgorithms", m.KexAlgorithms); err != nil {
		return EffectiveModel{}, fmt.Errorf("invalid %s model: %w", side, err)
	}
	if out.HostKeyAlgorithms, err = normalizeSliceOrEmpty("hostkeyalgorithms", m.HostKeyAlgorithms); err != nil {
		return EffectiveModel{}, fmt.Errorf("invalid %s model: %w", side, err)
	}
	if out.PubkeyAcceptedAlgorithms, err = normalizeSliceOrEmpty("pubkeyacceptedalgorithms", m.PubkeyAcceptedAlgorithms); err != nil {
		return EffectiveModel{}, fmt.Errorf("invalid %s model: %w", side, err)
	}
	if out.Ciphers, err = normalizeSliceOrEmpty("ciphers", m.Ciphers); err != nil {
		return EffectiveModel{}, fmt.Errorf("invalid %s model: %w", side, err)
	}
	if out.MACs, err = normalizeSliceOrEmpty("macs", m.MACs); err != nil {
		return EffectiveModel{}, fmt.Errorf("invalid %s model: %w", side, err)
	}
	if out.CASignatureAlgorithms, err = normalizeSliceOrEmpty("casignaturealgorithms", m.CASignatureAlgorithms); err != nil {
		return EffectiveModel{}, fmt.Errorf("invalid %s model: %w", side, err)
	}

	if m.PermitRootLogin != "" {
		if out.PermitRootLogin, err = normalizePermitRootLogin(m.PermitRootLogin); err != nil {
			return EffectiveModel{}, fmt.Errorf("invalid %s model: %w", side, err)
		}
	}
	if m.AllowTCPForwarding != "" {
		if out.AllowTCPForwarding, err = normalizeAllowTCPForwarding(m.AllowTCPForwarding); err != nil {
			return EffectiveModel{}, fmt.Errorf("invalid %s model: %w", side, err)
		}
	}
	if m.GatewayPorts != "" {
		if out.GatewayPorts, err = normalizeGatewayPorts(m.GatewayPorts); err != nil {
			return EffectiveModel{}, fmt.Errorf("invalid %s model: %w", side, err)
		}
	}
	if m.PermitUserEnvironment != "" {
		if out.PermitUserEnvironment, err = normalizePermitUserEnvironment(m.PermitUserEnvironment); err != nil {
			return EffectiveModel{}, fmt.Errorf("invalid %s model: %w", side, err)
		}
	}
	for _, field := range []struct {
		name string
		src  string
		dst  *string
	}{
		{"passwordauthentication", m.PasswordAuthentication, &out.PasswordAuthentication},
		{"permitemptypasswords", m.PermitEmptyPasswords, &out.PermitEmptyPasswords},
		{"kbdinteractiveauthentication", m.KbdInteractiveAuthentication, &out.KbdInteractiveAuthentication},
		{"allowagentforwarding", m.AllowAgentForwarding, &out.AllowAgentForwarding},
		{"x11forwarding", m.X11Forwarding, &out.X11Forwarding},
		{"strictmodes", m.StrictModes, &out.StrictModes},
	} {
		if field.src != "" {
			norm, bErr := normalizeSSHBool(field.name, field.src)
			if bErr != nil {
				return EffectiveModel{}, fmt.Errorf("invalid %s model: %w", side, bErr)
			}
			*field.dst = norm
		}
	}
	if m.WarnWeakCrypto != "" {
		if out.WarnWeakCrypto, err = normalizeWarnWeakCrypto(m.WarnWeakCrypto); err != nil {
			return EffectiveModel{}, fmt.Errorf("invalid %s model: %w", side, err)
		}
	}

	for _, num := range []struct {
		name string
		src  *int
		dst  **int
	}{
		{"maxauthtries", m.MaxAuthTries, &out.MaxAuthTries},
		{"maxsessions", m.MaxSessions, &out.MaxSessions},
		{"logingracetime", m.LoginGraceTime, &out.LoginGraceTime},
	} {
		if num.src != nil {
			if *num.src < 0 {
				return EffectiveModel{}, fmt.Errorf("invalid %s model: negative %s (%d)", side, num.name, *num.src)
			}
			*num.dst = intPtr(*num.src)
		}
	}
	if len(m.Unmodeled) > 0 {
		rawKeys := make([]string, 0, len(m.Unmodeled))
		for k := range m.Unmodeled {
			rawKeys = append(rawKeys, k)
		}
		sort.Strings(rawKeys)
		seenKeys := make(map[string]bool, len(rawKeys))
		unmodeled := make(map[string][]string, len(rawKeys))
		for _, rawKey := range rawKeys {
			normKey := strings.ToLower(strings.TrimSpace(rawKey))
			if normKey == "" {
				return EffectiveModel{}, fmt.Errorf("invalid %s model: empty unmodeled directive name", side)
			}
			if seenKeys[normKey] {
				return EffectiveModel{}, fmt.Errorf("invalid %s model: duplicate unmodeled directive %q", side, normKey)
			}
			seenKeys[normKey] = true
			vals := m.Unmodeled[rawKey]
			if len(vals) == 0 {
				continue
			}
			copied := make([]string, 0, len(vals))
			for _, v := range vals {
				tv := strings.TrimSpace(v)
				if tv == "" {
					return EffectiveModel{}, fmt.Errorf("invalid %s model: empty value for unmodeled directive %q", side, normKey)
				}
				copied = append(copied, tv)
			}
			unmodeled[normKey] = copied
		}
		if len(unmodeled) > 0 {
			out.Unmodeled = unmodeled
		}
	}
	return out, nil
}

func normalizeSliceOrEmpty(directive string, items []string) ([]string, error) {
	if len(items) == 0 {
		return nil, nil
	}
	out := make([]string, 0, len(items))
	for _, raw := range items {
		tok := strings.ToLower(strings.TrimSpace(raw))
		if tok == "" || strings.Contains(tok, ",") || hasInvalidAlgChar(tok) {
			return nil, fmt.Errorf("directive %q contains invalid algorithm token %q", directive, raw)
		}
		out = append(out, tok)
	}
	sort.Strings(out)
	return slices.Compact(out), nil
}

func resolvePairWithDefault(baseVal, headVal, defaultVal string) (string, string, bool) {
	if baseVal == "" && headVal == "" {
		return "", "", false
	}
	if baseVal == "" {
		baseVal = defaultVal
	}
	if headVal == "" {
		headVal = defaultVal
	}
	return baseVal, headVal, true
}

func checkPermitRootLogin(baseVal, headVal string, regressions *[]Regression) {
	b, h, ok := resolvePairWithDefault(baseVal, headVal, "prohibit-password")
	if !ok {
		return
	}
	if permitRootLoginRank(h) > permitRootLoginRank(b) {
		*regressions = append(*regressions, Regression{
			Directive: "permitrootlogin",
			Kind:      "capability_expansion",
			BaseValue: b,
			HeadValue: h,
			Summary:   fmt.Sprintf("permitrootlogin expanded from %s to %s", b, h),
		})
	}
}

func permitRootLoginRank(val string) int {
	switch val {
	case "no":
		return 0
	case "forced-commands-only":
		return 1
	case "prohibit-password":
		return 2
	case "yes":
		return 3
	default:
		return 4
	}
}

func checkAllowTCPForwarding(baseVal, headVal string, regressions *[]Regression) {
	b, h, ok := resolvePairWithDefault(baseVal, headVal, "yes")
	if !ok {
		return
	}
	baseMask := allowTCPForwardingMask(b)
	headMask := allowTCPForwardingMask(h)
	if (headMask &^ baseMask) != 0 {
		*regressions = append(*regressions, Regression{
			Directive: "allowtcpforwarding",
			Kind:      "capability_expansion",
			BaseValue: b,
			HeadValue: h,
			Summary:   fmt.Sprintf("allowtcpforwarding %s is not a subset of base %s", h, b),
		})
	}
}

func allowTCPForwardingMask(val string) uint8 {
	switch val {
	case "no":
		return 0
	case "local":
		return 1
	case "remote":
		return 2
	case "yes":
		return 3
	default:
		return 7
	}
}

func checkGatewayPorts(baseVal, headVal string, regressions *[]Regression) {
	b, h, ok := resolvePairWithDefault(baseVal, headVal, "no")
	if !ok {
		return
	}
	if gatewayPortsRank(h) > gatewayPortsRank(b) {
		*regressions = append(*regressions, Regression{
			Directive: "gatewayports",
			Kind:      "capability_expansion",
			BaseValue: b,
			HeadValue: h,
			Summary:   fmt.Sprintf("gatewayports expanded from %s to %s", b, h),
		})
	}
}

func gatewayPortsRank(val string) int {
	switch val {
	case "no":
		return 0
	case "clientspecified":
		return 1
	case "yes":
		return 2
	default:
		return 3
	}
}

func checkBoolAllow(directive, defaultVal, baseVal, headVal string, regressions *[]Regression) {
	b, h, ok := resolvePairWithDefault(baseVal, headVal, defaultVal)
	if !ok {
		return
	}
	if b == "no" && h == "yes" {
		*regressions = append(*regressions, Regression{
			Directive: directive,
			Kind:      "capability_expansion",
			BaseValue: b,
			HeadValue: h,
			Summary:   fmt.Sprintf("%s expanded from no to yes", directive),
		})
	}
}

func checkPermitUserEnvironment(baseVal, headVal string, regressions *[]Regression) {
	b, h, ok := resolvePairWithDefault(baseVal, headVal, "no")
	if !ok {
		return
	}
	if b == h || h == "no" || b == "yes" {
		return
	}
	if h == "yes" {
		*regressions = append(*regressions, Regression{
			Directive: "permituserenvironment",
			Kind:      "capability_expansion",
			BaseValue: b,
			HeadValue: h,
			Summary:   fmt.Sprintf("permituserenvironment expanded from %s to yes", b),
		})
		return
	}
	headPatterns := strings.Split(h, ",")
	if b == "no" {
		*regressions = append(*regressions, Regression{
			Directive: "permituserenvironment",
			Kind:      "capability_expansion",
			BaseValue: b,
			HeadValue: h,
			Added:     headPatterns,
			Summary:   fmt.Sprintf("permituserenvironment expanded from no to %s", h),
		})
		return
	}
	basePatterns := strings.Split(b, ",")
	var uncovered []string
	for _, hp := range headPatterns {
		covered := false
		for _, bp := range basePatterns {
			if bp == hp || envPatternCovers(bp, hp) {
				covered = true
				break
			}
		}
		if !covered {
			uncovered = append(uncovered, hp)
		}
	}
	if len(uncovered) > 0 {
		*regressions = append(*regressions, Regression{
			Directive: "permituserenvironment",
			Kind:      "capability_expansion",
			BaseValue: b,
			HeadValue: h,
			Added:     uncovered,
			Summary:   fmt.Sprintf("permituserenvironment added env pattern(s) not covered by base (%s): %s", b, strings.Join(uncovered, ",")),
		})
	}
}

// envPatternCovers reports whether every environment variable name matched by
// headPat is also matched by basePat under OpenSSH '*'/'?' wildcard semantics.
// Returning true guarantees L(headPat) ⊆ L(basePat); ambiguous cases return false.
func envPatternCovers(basePat, headPat string) bool {
	bi, hi := 0, 0
	starIdx, matchIdx := -1, 0
	for hi < len(headPat) {
		if bi < len(basePat) && basePat[bi] == '*' {
			starIdx = bi
			matchIdx = hi
			bi++
			continue
		}
		if bi < len(basePat) && ((basePat[bi] == '?' && headPat[hi] != '*') || basePat[bi] == headPat[hi]) {
			bi++
			hi++
			continue
		}
		if starIdx != -1 {
			bi = starIdx + 1
			matchIdx++
			hi = matchIdx
			continue
		}
		return false
	}
	for bi < len(basePat) && basePat[bi] == '*' {
		bi++
	}
	return bi == len(basePat)
}

func checkStrictModes(baseVal, headVal string, regressions *[]Regression) {
	b, h, ok := resolvePairWithDefault(baseVal, headVal, "yes")
	if !ok {
		return
	}
	if b == "yes" && h == "no" {
		*regressions = append(*regressions, Regression{
			Directive: "strictmodes",
			Kind:      "guard_disabled",
			BaseValue: b,
			HeadValue: h,
			Summary:   "strictmodes weakened from yes to no",
		})
	}
}

func checkWarnWeakCrypto(baseVal, headVal string, regressions *[]Regression) {
	b, h, ok := resolvePairWithDefault(baseVal, headVal, "yes")
	if !ok {
		return
	}
	if warnWeakCryptoSuppressionRank(h) > warnWeakCryptoSuppressionRank(b) {
		*regressions = append(*regressions, Regression{
			Directive: "warnweakcrypto",
			Kind:      "guard_disabled",
			BaseValue: b,
			HeadValue: h,
			Summary:   fmt.Sprintf("warnweakcrypto weakened from %s to %s", b, h),
		})
	}
}

func warnWeakCryptoSuppressionRank(val string) int {
	switch val {
	case "yes":
		return 0
	case "no-pq-kex":
		return 1
	case "no":
		return 2
	default:
		return 3
	}
}

func checkNumericLimit(directive string, defaultLimit int, zeroIsUnlimited bool, basePtr, headPtr *int, regressions *[]Regression) {
	if basePtr == nil && headPtr == nil {
		return
	}
	baseRaw := defaultLimit
	if basePtr != nil {
		baseRaw = *basePtr
	}
	headRaw := defaultLimit
	if headPtr != nil {
		headRaw = *headPtr
	}
	if effectiveNumericBound(headRaw, zeroIsUnlimited) > effectiveNumericBound(baseRaw, zeroIsUnlimited) {
		bStr := formatNumericBound(baseRaw, zeroIsUnlimited)
		hStr := formatNumericBound(headRaw, zeroIsUnlimited)
		*regressions = append(*regressions, Regression{
			Directive: directive,
			Kind:      "limit_expansion",
			BaseValue: bStr,
			HeadValue: hStr,
			Summary:   fmt.Sprintf("%s limit expanded from %s to %s", directive, bStr, hStr),
		})
	}
}

func effectiveNumericBound(v int, zeroIsUnlimited bool) int {
	if zeroIsUnlimited && v == 0 {
		return math.MaxInt
	}
	return v
}

func formatNumericBound(v int, zeroIsUnlimited bool) string {
	if zeroIsUnlimited && v == 0 {
		return "0 (unlimited)"
	}
	return strconv.Itoa(v)
}

func checkAlgorithmSet(
	directive string,
	baseAlgs, headAlgs []string,
	strictSubset bool,
	checkPostureLoss func(head []string) (lost bool, reason string),
	isAuthorizedAddition func(alg string) bool,
	regressions *[]Regression,
	additions *[]AuthorizedAddition,
) {
	if len(baseAlgs) == 0 && len(headAlgs) == 0 {
		return
	}

	baseSet := make(map[string]bool, len(baseAlgs))
	for _, a := range baseAlgs {
		baseSet[a] = true
	}
	headSet := make(map[string]bool, len(headAlgs))
	for _, a := range headAlgs {
		headSet[a] = true
	}

	if checkPostureLoss != nil {
		if lost, reason := checkPostureLoss(headAlgs); lost {
			var removed []string
			for _, a := range baseAlgs {
				if !headSet[a] {
					removed = append(removed, a)
				}
			}
			*regressions = append(*regressions, Regression{
				Directive: directive,
				Kind:      "pqc_downgrade",
				BaseValue: strings.Join(baseAlgs, ","),
				HeadValue: strings.Join(headAlgs, ","),
				Removed:   removed,
				Summary:   fmt.Sprintf("%s %s", directive, reason),
			})
		}
	}

	var unauthorizedAdded []string
	var authorizedAdded []string
	for _, alg := range headAlgs {
		if baseSet[alg] {
			continue
		}
		if !strictSubset && isAuthorizedAddition != nil && isAuthorizedAddition(alg) {
			authorizedAdded = append(authorizedAdded, alg)
		} else {
			unauthorizedAdded = append(unauthorizedAdded, alg)
		}
	}

	if len(authorizedAdded) > 0 {
		*additions = append(*additions, AuthorizedAddition{
			Directive:  directive,
			Algorithms: authorizedAdded,
		})
	}
	if len(unauthorizedAdded) > 0 {
		modeNote := "unauthorized algorithm(s)"
		if strictSubset {
			modeNote = "algorithm(s) outside strict base subset"
		}
		*regressions = append(*regressions, Regression{
			Directive: directive,
			Kind:      "algorithm_expansion",
			BaseValue: strings.Join(baseAlgs, ","),
			HeadValue: strings.Join(headAlgs, ","),
			Added:     unauthorizedAdded,
			Summary:   fmt.Sprintf("%s added %s: %s", directive, modeNote, strings.Join(unauthorizedAdded, ",")),
		})
	}
}

func openSSHMLKEMLevel(tok string) (int, bool) {
	switch strings.ToLower(strings.TrimSpace(tok)) {
	case "mlkem768x25519-sha256", "mlkem768nistp256-sha256":
		return 3, true
	case "mlkem1024nistp384-sha384":
		return 5, true
	default:
		return 0, false
	}
}

func isAnyMLKEMAlg(tok string) bool {
	if _, ok := openSSHMLKEMLevel(tok); ok {
		return true
	}
	return strings.Contains(strings.ToLower(strings.TrimSpace(tok)), "mlkem")
}

func isAuthorizedMLKEMAddition(tok string, pol policy.Policy) bool {
	lvl, ok := openSSHMLKEMLevel(tok)
	if !ok {
		return false
	}
	d := pol.EvaluatePQCKEM(tok, lvl)
	return d.Reason == "" && d.Posture == model.PosturePQCReady
}

func hasLostMLKEM(baseAlgs, headAlgs []string, pol policy.Policy) (bool, string) {
	baseHasCompliant := slices.ContainsFunc(baseAlgs, func(a string) bool {
		return isAuthorizedMLKEMAddition(a, pol)
	})
	headHasCompliant := slices.ContainsFunc(headAlgs, func(a string) bool {
		return isAuthorizedMLKEMAddition(a, pol)
	})
	if baseHasCompliant && !headHasCompliant {
		return true, fmt.Sprintf("removed all policy-compliant ML-KEM KEX algorithms under %s", pol.Profile)
	}
	baseHasAny := slices.ContainsFunc(baseAlgs, isAnyMLKEMAlg)
	headHasAny := slices.ContainsFunc(headAlgs, isAnyMLKEMAlg)
	if baseHasAny && !headHasAny {
		return true, "removed all ML-KEM hybrid KEX algorithms"
	}
	return false, ""
}

func isAuthorizedHostKeyAddition(tok string, pol policy.Policy) bool {
	if !policy.IsValidSSHMLDSA(tok) {
		return false
	}
	d := pol.EvaluateSSHHostKey(tok)
	return d.Reason == "" && d.Posture == model.PosturePQCReady
}

func isAuthorizedPubkeyAddition(tok string, pol policy.Policy) bool {
	if !policy.IsValidSSHMLDSA(tok) {
		return false
	}
	d := pol.EvaluateSSHPubkey(tok)
	return d.Reason == "" && d.Posture == model.PosturePQCReady
}

func isAuthorizedCASigAddition(tok string, pol policy.Policy) bool {
	clean := strings.ToLower(strings.TrimSpace(tok))
	if strings.HasSuffix(clean, "-cert") || !policy.IsValidSSHMLDSA(clean) {
		return false
	}
	d := pol.EvaluateSSHHostKey(clean)
	return d.Reason == "" && d.Posture == model.PosturePQCReady
}

func hasLostSSHMLDSA(baseAlgs, headAlgs []string, isCompliant func(string) bool, label string) (bool, string) {
	baseCompliant := slices.ContainsFunc(baseAlgs, isCompliant)
	headCompliant := slices.ContainsFunc(headAlgs, isCompliant)
	if baseCompliant && !headCompliant {
		return true, fmt.Sprintf("removed all policy-compliant %s algorithms", label)
	}
	baseAnyPQC := slices.ContainsFunc(baseAlgs, policy.IsValidSSHMLDSA)
	headAnyPQC := slices.ContainsFunc(headAlgs, policy.IsValidSSHMLDSA)
	if baseAnyPQC && !headAnyPQC {
		return true, fmt.Sprintf("removed all %s algorithms", label)
	}
	return false, ""
}

func isAuthorizedStrongCipher(tok string, pol policy.Policy) bool {
	clean := strings.ToLower(strings.TrimSpace(tok))
	if pol.Profile == policy.ProfileCNSA20 {
		return clean == "aes256-gcm@openssh.com"
	}
	switch clean {
	case "aes256-gcm@openssh.com",
		"chacha20-poly1305@openssh.com",
		"aes128-gcm@openssh.com":
		return true
	default:
		return false
	}
}

func isAuthorizedStrongMAC(tok string, pol policy.Policy) bool {
	clean := strings.ToLower(strings.TrimSpace(tok))
	if pol.Profile == policy.ProfileCNSA20 {
		return clean == "hmac-sha2-512-etm@openssh.com"
	}
	switch clean {
	case "hmac-sha2-512-etm@openssh.com",
		"hmac-sha2-256-etm@openssh.com",
		"umac-128-etm@openssh.com":
		return true
	default:
		return false
	}
}
