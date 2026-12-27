package sshdiff

import (
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/mattpjohnston/latis/internal/policy"
)

// ParseEffectiveOutput parses `sshd -T` effective configuration lines into a canonical
// EffectiveModel, normalizing OpenSSH synonyms and failing closed on malformed lines
// or unrecognized values of any modeled security directive.
func ParseEffectiveOutput(raw string) (EffectiveModel, error) {
	var m EffectiveModel
	var seen map[string]bool
	var challengeRespFallback string
	var pubkeyTypesFallback []string

	lines := strings.Split(raw, "\n")
	for idx, rawLine := range lines {
		lineNo := idx + 1
		line := strings.TrimSpace(strings.TrimSuffix(rawLine, "\r"))
		if line == "" {
			continue
		}
		sep := strings.IndexAny(line, " \t")
		if sep <= 0 {
			return EffectiveModel{}, fmt.Errorf("line %d: malformed sshd -T line %q (missing value)", lineNo, line)
		}
		directive := strings.ToLower(strings.TrimSpace(line[:sep]))
		rawVal := strings.TrimSpace(line[sep+1:])
		if rawVal == "" {
			return EffectiveModel{}, fmt.Errorf("line %d: empty value for directive %q", lineNo, directive)
		}
		val := strings.ToLower(rawVal)
		if seen == nil {
			seen = make(map[string]bool, 20)
		}

		switch directive {
		case "kexalgorithms":
			algs, err := parseAlgorithmSet(directive, val)
			if err != nil {
				return EffectiveModel{}, fmt.Errorf("line %d: %w", lineNo, err)
			}
			if !seen[directive] {
				m.KexAlgorithms = algs
				seen[directive] = true
			}
		case "hostkeyalgorithms":
			algs, err := parseAlgorithmSet(directive, val)
			if err != nil {
				return EffectiveModel{}, fmt.Errorf("line %d: %w", lineNo, err)
			}
			if !seen[directive] {
				m.HostKeyAlgorithms = algs
				seen[directive] = true
			}
		case "pubkeyacceptedalgorithms":
			algs, err := parseAlgorithmSet(directive, val)
			if err != nil {
				return EffectiveModel{}, fmt.Errorf("line %d: %w", lineNo, err)
			}
			if !seen[directive] {
				m.PubkeyAcceptedAlgorithms = algs
				seen[directive] = true
			}
		case "pubkeyacceptedkeytypes":
			algs, err := parseAlgorithmSet(directive, val)
			if err != nil {
				return EffectiveModel{}, fmt.Errorf("line %d: %w", lineNo, err)
			}
			if !seen[directive] {
				pubkeyTypesFallback = algs
				seen[directive] = true
			}
		case "ciphers":
			algs, err := parseAlgorithmSet(directive, val)
			if err != nil {
				return EffectiveModel{}, fmt.Errorf("line %d: %w", lineNo, err)
			}
			if !seen[directive] {
				m.Ciphers = algs
				seen[directive] = true
			}
		case "macs":
			algs, err := parseAlgorithmSet(directive, val)
			if err != nil {
				return EffectiveModel{}, fmt.Errorf("line %d: %w", lineNo, err)
			}
			if !seen[directive] {
				m.MACs = algs
				seen[directive] = true
			}
		case "casignaturealgorithms":
			algs, err := parseAlgorithmSet(directive, val)
			if err != nil {
				return EffectiveModel{}, fmt.Errorf("line %d: %w", lineNo, err)
			}
			if !seen[directive] {
				m.CASignatureAlgorithms = algs
				seen[directive] = true
			}
		case "permitrootlogin":
			norm, err := normalizePermitRootLogin(val)
			if err != nil {
				return EffectiveModel{}, fmt.Errorf("line %d: %w", lineNo, err)
			}
			if !seen[directive] {
				m.PermitRootLogin = norm
				seen[directive] = true
			}
		case "passwordauthentication":
			norm, err := normalizeSSHBool(directive, val)
			if err != nil {
				return EffectiveModel{}, fmt.Errorf("line %d: %w", lineNo, err)
			}
			if !seen[directive] {
				m.PasswordAuthentication = norm
				seen[directive] = true
			}
		case "permitemptypasswords":
			norm, err := normalizeSSHBool(directive, val)
			if err != nil {
				return EffectiveModel{}, fmt.Errorf("line %d: %w", lineNo, err)
			}
			if !seen[directive] {
				m.PermitEmptyPasswords = norm
				seen[directive] = true
			}
		case "kbdinteractiveauthentication":
			norm, err := normalizeSSHBool(directive, val)
			if err != nil {
				return EffectiveModel{}, fmt.Errorf("line %d: %w", lineNo, err)
			}
			if !seen[directive] {
				m.KbdInteractiveAuthentication = norm
				seen[directive] = true
			}
		case "challengeresponseauthentication":
			norm, err := normalizeSSHBool(directive, val)
			if err != nil {
				return EffectiveModel{}, fmt.Errorf("line %d: %w", lineNo, err)
			}
			if !seen[directive] {
				challengeRespFallback = norm
				seen[directive] = true
			}
		case "allowagentforwarding":
			norm, err := normalizeSSHBool(directive, val)
			if err != nil {
				return EffectiveModel{}, fmt.Errorf("line %d: %w", lineNo, err)
			}
			if !seen[directive] {
				m.AllowAgentForwarding = norm
				seen[directive] = true
			}
		case "allowtcpforwarding":
			norm, err := normalizeAllowTCPForwarding(val)
			if err != nil {
				return EffectiveModel{}, fmt.Errorf("line %d: %w", lineNo, err)
			}
			if !seen[directive] {
				m.AllowTCPForwarding = norm
				seen[directive] = true
			}
		case "gatewayports":
			norm, err := normalizeGatewayPorts(val)
			if err != nil {
				return EffectiveModel{}, fmt.Errorf("line %d: %w", lineNo, err)
			}
			if !seen[directive] {
				m.GatewayPorts = norm
				seen[directive] = true
			}
		case "x11forwarding":
			norm, err := normalizeSSHBool(directive, val)
			if err != nil {
				return EffectiveModel{}, fmt.Errorf("line %d: %w", lineNo, err)
			}
			if !seen[directive] {
				m.X11Forwarding = norm
				seen[directive] = true
			}
		case "permituserenvironment":
			norm, err := normalizePermitUserEnvironment(rawVal)
			if err != nil {
				return EffectiveModel{}, fmt.Errorf("line %d: %w", lineNo, err)
			}
			if !seen[directive] {
				m.PermitUserEnvironment = norm
				seen[directive] = true
			}
		case "strictmodes":
			norm, err := normalizeSSHBool(directive, val)
			if err != nil {
				return EffectiveModel{}, fmt.Errorf("line %d: %w", lineNo, err)
			}
			if !seen[directive] {
				m.StrictModes = norm
				seen[directive] = true
			}
		case "warnweakcrypto":
			norm, err := normalizeWarnWeakCrypto(val)
			if err != nil {
				return EffectiveModel{}, fmt.Errorf("line %d: %w", lineNo, err)
			}
			if !seen[directive] {
				m.WarnWeakCrypto = norm
				seen[directive] = true
			}
		case "maxauthtries":
			n, err := parseNonNegativeInt(directive, val)
			if err != nil {
				return EffectiveModel{}, fmt.Errorf("line %d: %w", lineNo, err)
			}
			if !seen[directive] {
				m.MaxAuthTries = intPtr(n)
				seen[directive] = true
			}
		case "maxsessions":
			n, err := parseNonNegativeInt(directive, val)
			if err != nil {
				return EffectiveModel{}, fmt.Errorf("line %d: %w", lineNo, err)
			}
			if !seen[directive] {
				m.MaxSessions = intPtr(n)
				seen[directive] = true
			}
		case "logingracetime":
			n, err := parseNonNegativeInt(directive, val)
			if err != nil {
				return EffectiveModel{}, fmt.Errorf("line %d: %w", lineNo, err)
			}
			if !seen[directive] {
				m.LoginGraceTime = intPtr(n)
				seen[directive] = true
			}
		default:
			if m.Unmodeled == nil {
				m.Unmodeled = make(map[string][]string)
			}
			m.Unmodeled[directive] = append(m.Unmodeled[directive], rawVal)
		}
	}

	if !seen["kbdinteractiveauthentication"] && challengeRespFallback != "" {
		m.KbdInteractiveAuthentication = challengeRespFallback
	}
	if !seen["pubkeyacceptedalgorithms"] && len(pubkeyTypesFallback) > 0 {
		m.PubkeyAcceptedAlgorithms = pubkeyTypesFallback
	}
	return m, nil
}

func intPtr(v int) *int {
	return &v
}

func parseAlgorithmSet(directive, rawVal string) ([]string, error) {
	trimmed := strings.TrimSpace(rawVal)
	if trimmed == "" {
		return nil, fmt.Errorf("directive %q has empty algorithm list", directive)
	}
	if strings.HasPrefix(trimmed, "+") || strings.HasPrefix(trimmed, "-") || strings.HasPrefix(trimmed, "^") {
		return nil, fmt.Errorf("directive %q contains unexpanded modifier in %q", directive, rawVal)
	}
	parts := strings.Split(trimmed, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		tok := strings.ToLower(strings.TrimSpace(part))
		if tok == "" {
			return nil, fmt.Errorf("directive %q contains empty algorithm entry in %q", directive, rawVal)
		}
		if hasInvalidAlgChar(tok) {
			return nil, fmt.Errorf("directive %q contains invalid algorithm token %q", directive, tok)
		}
		out = append(out, tok)
	}
	sort.Strings(out)
	return slices.Compact(out), nil
}

func hasInvalidAlgChar(tok string) bool {
	if strings.HasPrefix(tok, "+") || strings.HasPrefix(tok, "-") || strings.HasPrefix(tok, "^") {
		return true
	}
	for i := range len(tok) {
		b := tok[i]
		if b <= 0x20 || b >= 0x7f {
			return true
		}
	}
	return false
}

func normalizePermitRootLogin(val string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(val)) {
	case "no":
		return "no", nil
	case "forced-commands-only":
		return "forced-commands-only", nil
	case "prohibit-password", "without-password":
		return "prohibit-password", nil
	case "yes":
		return "yes", nil
	default:
		return "", fmt.Errorf("unrecognized permitrootlogin value %q", val)
	}
}

func normalizeAllowTCPForwarding(val string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(val)) {
	case "no":
		return "no", nil
	case "local":
		return "local", nil
	case "remote":
		return "remote", nil
	case "yes", "all":
		return "yes", nil
	default:
		return "", fmt.Errorf("unrecognized allowtcpforwarding value %q", val)
	}
}

func normalizeGatewayPorts(val string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(val)) {
	case "no":
		return "no", nil
	case "clientspecified":
		return "clientspecified", nil
	case "yes":
		return "yes", nil
	default:
		return "", fmt.Errorf("unrecognized gatewayports value %q", val)
	}
}

func normalizeSSHBool(directive, val string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(val)) {
	case "no":
		return "no", nil
	case "yes":
		return "yes", nil
	default:
		return "", fmt.Errorf("unrecognized %s value %q", directive, val)
	}
}

func normalizePermitUserEnvironment(rawVal string) (string, error) {
	trimmed := strings.TrimSpace(rawVal)
	if trimmed == "" {
		return "", fmt.Errorf("empty permituserenvironment value")
	}
	if strings.EqualFold(trimmed, "no") {
		return "no", nil
	}
	if strings.EqualFold(trimmed, "yes") {
		return "yes", nil
	}
	parts := strings.Split(trimmed, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		tok := strings.TrimSpace(part)
		if tok == "" {
			return "", fmt.Errorf("permituserenvironment contains empty pattern entry in %q", rawVal)
		}
		if hasInvalidEnvPatternChar(tok) {
			return "", fmt.Errorf("permituserenvironment contains invalid pattern %q", tok)
		}
		out = append(out, tok)
	}
	sort.Strings(out)
	out = slices.Compact(out)
	if len(out) == 1 && (strings.EqualFold(out[0], "no") || strings.EqualFold(out[0], "yes")) {
		return "", fmt.Errorf("permituserenvironment pattern list %q is ambiguous with boolean keyword %q", rawVal, out[0])
	}
	return strings.Join(out, ","), nil
}

func hasInvalidEnvPatternChar(tok string) bool {
	for i := range len(tok) {
		b := tok[i]
		if b <= 0x20 || b >= 0x7f || b == '=' || b == '!' || b == '"' || b == '\'' || b == '\\' {
			return true
		}
	}
	return false
}

func normalizeWarnWeakCrypto(val string) (string, error) {
	clean := strings.ToLower(strings.TrimSpace(val))
	switch policy.ParseSSHWarnWeakCrypto(clean) {
	case policy.SSHWarnWeakCryptoEnabled:
		return "yes", nil
	case policy.SSHWarnWeakCryptoDisabled:
		if clean == "no-pq-kex" {
			return "no-pq-kex", nil
		}
		return "no", nil
	case policy.SSHWarnWeakCryptoUnknown:
		return "", fmt.Errorf("unrecognized warnweakcrypto value %q", val)
	default:
		return "", fmt.Errorf("unrecognized warnweakcrypto value %q", val)
	}
}

func parseNonNegativeInt(directive, val string) (int, error) {
	n, err := strconv.Atoi(strings.TrimSpace(val))
	if err != nil || n < 0 {
		return 0, fmt.Errorf("unrecognized %s numeric limit %q", directive, val)
	}
	return n, nil
}
