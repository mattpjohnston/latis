package gitutil

import (
	"bytes"
	"context"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"strings"
)

const redactedMarker = "[REDACTED]"

var (
	rePEMPrivateKey = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)`)
	reSchemeURL     = regexp.MustCompile(`[A-Za-z][A-Za-z0-9+.-]*://[^\s"'<>()]+`)
	reQueryParam    = regexp.MustCompile(`([?&]|\\u0026|&amp;)([A-Za-z0-9_.-]+)=([^&#\s"'<>\\` + "`" + `]+)`)
	reSCPCredential = regexp.MustCompile(`(^|[\s"'(\[])([A-Za-z0-9._-]+):([^:@\s"'<>]+)@([A-Za-z0-9._-]+:[A-Za-z0-9._~/-]+)`)
	reJSONField     = regexp.MustCompile(`("([^"\r\n]*)")(\s*:\s*)"([^"\r\n]+)"`)
	reGoHeaderMap   = regexp.MustCompile(`\b([A-Za-z][A-Za-z0-9-]*):\[(\[REDACTED\]|[^\r\n\]]+)\]`)
	reCookieHeader  = regexp.MustCompile(`(?im)(^|[\s"'(\[><*,])((?:Set-)?Cookie)(\s*:\s*)([^\r\n"']+)`)
	reAuthHeader    = regexp.MustCompile(`(?i)(^|[\s"'(\[><*,])([A-Za-z][A-Za-z0-9_-]*)(\s*:\s*)(?:(Bearer|Basic|Token|Digest|OAuth|ApiKey|AWS4-HMAC-SHA256|Bot|Key|PAT|SSWS|SharedKey|Negotiate|NTLM)(\s+))?(?:"([^"\r\n]+)"|'([^'\r\n]+)'|([^\s"',;\}]+))`)
	reBearerToken   = regexp.MustCompile(`(?i)\b(Bearer)(\s+)([^\s"',;\}]+)`)
	reSecretAssign  = regexp.MustCompile(`\b([A-Za-z][A-Za-z0-9_.-]*)(\s*=\s*)(?:"([^"\r\n]+)"|'([^'\r\n]+)'|([^\s"',;\}&\\]+))`)
	reKnownToken    = regexp.MustCompile(
		`\b(?:` +
			`(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{6,}` +
			`|github_pat_[A-Za-z0-9_]{12,}` +
			`|(?:glpat|gloas|glrt|gldt)-[A-Za-z0-9._-]{8,}` +
			`|sk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{12,}` +
			`|(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{12,}` +
			`|(?:AKIA|ASIA)[0-9A-Z]{16}` +
			`|AIza[0-9A-Za-z_-]{20,}` +
			`|xox[baprs]-[A-Za-z0-9-]{10,}` +
			`|npm_[A-Za-z0-9]{12,}` +
			`|pypi-[A-Za-z0-9_-]{16,}` +
			`|eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}` +
			`)`,
	)
)

// RunGH executes the gh CLI in dir with GH_REPO stripped from the environment.
// On failure, stderr (falling back to stdout) is redacted before being wrapped
// in the returned error so credentials never leak into console output, reports,
// or checkpoints.
func RunGH(ctx context.Context, dir string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "gh", args...)
	cmd.Dir = dir
	cmd.Env = CleanGHEnv(os.Environ())
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		detail := strings.TrimSpace(stderr.String())
		if detail == "" {
			detail = strings.TrimSpace(stdout.String())
		}
		detail = RedactHelperOutput(detail)
		if detail == "" {
			return nil, err
		}
		return nil, fmt.Errorf("%w (%s)", err, detail)
	}
	return stdout.Bytes(), nil
}

// RedactHelperOutput replaces credentials (auth and API-key headers, URL userinfo
// and signed query parameters, private keys, secret assignments, and known token
// prefixes) with [REDACTED] while preserving ordinary error text.
func RedactHelperOutput(raw string) string {
	if raw == "" {
		return ""
	}
	s := rePEMPrivateKey.ReplaceAllString(raw, redactedMarker)
	s = reSchemeURL.ReplaceAllStringFunc(s, redactSchemeURL)
	s = reQueryParam.ReplaceAllStringFunc(s, redactQueryParamMatch)
	s = reSCPCredential.ReplaceAllStringFunc(s, redactSCPMatch)
	s = reJSONField.ReplaceAllStringFunc(s, redactJSONFieldMatch)
	s = reGoHeaderMap.ReplaceAllStringFunc(s, redactGoHeaderMapMatch)
	s = reCookieHeader.ReplaceAllStringFunc(s, redactCookieHeaderMatch)
	s = reAuthHeader.ReplaceAllStringFunc(s, redactAuthHeaderMatch)
	s = reBearerToken.ReplaceAllStringFunc(s, redactBearerTokenMatch)
	s = reSecretAssign.ReplaceAllStringFunc(s, redactSecretAssignMatch)
	s = reKnownToken.ReplaceAllString(s, redactedMarker)
	return s
}

func splitTrailingDelims(tok string) (core, trail string) {
	for _, marker := range []string{"[" + redactedMarker + "]", redactedMarker} {
		if strings.HasPrefix(tok, marker) {
			rem := tok[len(marker):]
			if strings.Trim(rem, ",;:.])}") == "" {
				return marker, rem
			}
		}
	}
	end := len(tok)
	for end > 0 {
		switch tok[end-1] {
		case ',', ';', ':', '.', ')', ']', '}':
			end--
		default:
			return tok[:end], tok[end:]
		}
	}
	return "", tok
}

func isAlreadyRedacted(val string) bool {
	core, _ := splitTrailingDelims(strings.TrimSpace(val))
	return core == redactedMarker || core == "["+redactedMarker+"]"
}

func redactSchemeURL(raw string) string {
	core, trail := splitTrailingDelims(raw)
	if idx := strings.Index(core, "://"); idx > 0 {
		scheme := strings.ToLower(core[:idx])
		rest := core[idx+3:]
		authority := rest
		if sep := strings.IndexAny(rest, "/?#"); sep >= 0 {
			authority = rest[:sep]
		}
		if at := strings.LastIndexByte(authority, '@'); at > 0 {
			userInfo := authority[:at]
			hasPass := strings.ContainsRune(userInfo, ':')
			if !isAlreadyRedacted(userInfo) && (hasPass || scheme == "http" || scheme == "https" || reKnownToken.MatchString(userInfo)) {
				core = core[:idx+3] + redactedMarker + "@" + rest[at+1:]
			}
		}
	}
	if hash := strings.IndexByte(core, '#'); hash >= 0 && strings.Contains(core[hash+1:], "=") {
		core = core[:hash+1] + redactAmpParams(core[hash+1:])
	}
	return core + trail
}

func redactAmpParams(raw string) string {
	parts := strings.Split(raw, "&")
	changed := false
	for i, part := range parts {
		k, v, hasEq := strings.Cut(part, "=")
		if !hasEq || !isSensitiveParamName(k) || isAlreadyRedacted(v) {
			continue
		}
		parts[i] = k + "=" + redactedMarker
		changed = true
	}
	if !changed {
		return raw
	}
	return strings.Join(parts, "&")
}

func redactQueryParamMatch(match string) string {
	sub := reQueryParam.FindStringSubmatch(match)
	if len(sub) != 4 {
		return match
	}
	sep, name, val := sub[1], sub[2], sub[3]
	if !isSensitiveParamName(name) {
		return match
	}
	core, trail := splitTrailingDelims(val)
	if core == "" || isAlreadyRedacted(core) {
		return match
	}
	return sep + name + "=" + redactedMarker + trail
}

func redactSCPMatch(match string) string {
	sub := reSCPCredential.FindStringSubmatch(match)
	if len(sub) != 5 {
		return match
	}
	if sub[3] == redactedMarker {
		return match
	}
	return sub[1] + sub[2] + ":" + redactedMarker + "@" + sub[4]
}

func redactJSONFieldMatch(match string) string {
	sub := reJSONField.FindStringSubmatch(match)
	if len(sub) != 5 {
		return match
	}
	quotedKey, key, sep, val := sub[1], sub[2], sub[3], sub[4]
	if (!isSensitiveHeaderName(key) && !isSensitiveAssignmentName(key)) || isAlreadyRedacted(val) {
		return match
	}
	return quotedKey + sep + `"` + redactedMarker + `"`
}

func redactGoHeaderMapMatch(match string) string {
	sub := reGoHeaderMap.FindStringSubmatch(match)
	if len(sub) != 3 {
		return match
	}
	name, val := sub[1], sub[2]
	if !isSensitiveHeaderName(name) || isAlreadyRedacted(val) {
		return match
	}
	return name + ":[" + redactedMarker + "]"
}

func redactCookieHeaderMatch(match string) string {
	sub := reCookieHeader.FindStringSubmatch(match)
	if len(sub) != 5 {
		return match
	}
	prefix, name, sep, val := sub[1], sub[2], sub[3], sub[4]
	if isAlreadyRedacted(val) {
		return match
	}
	return prefix + name + sep + redactedMarker
}

func redactAuthHeaderMatch(match string) string {
	sub := reAuthHeader.FindStringSubmatch(match)
	if len(sub) != 9 {
		return match
	}
	prefix, name, sep, scheme, schemeSpace := sub[1], sub[2], sub[3], sub[4], sub[5]
	if !isSensitiveHeaderName(name) {
		return match
	}
	switch {
	case sub[6] != "":
		if isAlreadyRedacted(sub[6]) {
			return match
		}
		return prefix + name + sep + scheme + schemeSpace + `"` + redactedMarker + `"`
	case sub[7] != "":
		if isAlreadyRedacted(sub[7]) {
			return match
		}
		return prefix + name + sep + scheme + schemeSpace + `'` + redactedMarker + `'`
	default:
		core, trail := splitTrailingDelims(sub[8])
		if core == "" || isAlreadyRedacted(core) {
			return match
		}
		return prefix + name + sep + scheme + schemeSpace + redactedMarker + trail
	}
}

func redactBearerTokenMatch(match string) string {
	sub := reBearerToken.FindStringSubmatch(match)
	if len(sub) != 4 {
		return match
	}
	scheme, space, val := sub[1], sub[2], sub[3]
	core, trail := splitTrailingDelims(val)
	if core == "" || isAlreadyRedacted(core) {
		return match
	}
	return scheme + space + redactedMarker + trail
}

func redactSecretAssignMatch(match string) string {
	sub := reSecretAssign.FindStringSubmatch(match)
	if len(sub) != 6 {
		return match
	}
	name, eq := sub[1], sub[2]
	if !isSensitiveAssignmentName(name) {
		return match
	}
	switch {
	case sub[3] != "":
		if isAlreadyRedacted(sub[3]) {
			return match
		}
		return name + eq + `"` + redactedMarker + `"`
	case sub[4] != "":
		if isAlreadyRedacted(sub[4]) {
			return match
		}
		return name + eq + `'` + redactedMarker + `'`
	default:
		core, trail := splitTrailingDelims(sub[5])
		if core == "" || isAlreadyRedacted(core) {
			return match
		}
		return name + eq + redactedMarker + trail
	}
}

func normalizeKeyToken(name string) string {
	var b strings.Builder
	b.Grow(len(name))
	for i := 0; i < len(name); i++ {
		c := name[i]
		if c == '-' || c == '_' || c == '.' {
			continue
		}
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		b.WriteByte(c)
	}
	return b.String()
}

func isSensitiveParamName(raw string) bool {
	if decoded, err := url.QueryUnescape(raw); err == nil {
		raw = decoded
	}
	lower := strings.ToLower(strings.TrimSpace(raw))
	norm := normalizeKeyToken(lower)
	switch norm {
	case "authorization", "pwd", "pass", "sig", "jwt", "session", "sessionid",
		"cookie", "oauth", "googleaccessid", "awsaccesskeyid":
		return true
	}
	if strings.HasSuffix(lower, "_sig") || strings.HasSuffix(lower, "-sig") {
		return true
	}
	for _, suffix := range []string{"key", "token", "secret", "password", "passwd", "signature", "credential", "credentials", "auth"} {
		if strings.HasSuffix(norm, suffix) {
			return true
		}
	}
	return false
}

func isSensitiveHeaderName(raw string) bool {
	lower := strings.ToLower(strings.TrimSpace(raw))
	norm := normalizeKeyToken(lower)
	switch norm {
	case "authorization", "proxyauthorization", "cookie", "setcookie",
		"apikey", "apitoken", "authtoken", "accesstoken", "privatetoken",
		"refreshtoken", "sessiontoken", "securitytoken", "bearertoken",
		"githubtoken", "clientsecret", "secretkey", "apisecret", "appsecret",
		"sharedsecret", "webhooksecret", "subscriptionkey", "ocpapimsubscriptionkey",
		"password", "passwd":
		return true
	}
	if strings.HasPrefix(lower, "x-") {
		for _, suffix := range []string{"key", "token", "secret", "password", "auth", "signature", "credential", "credentials"} {
			if strings.HasSuffix(norm, suffix) {
				return true
			}
		}
	}
	return false
}

func isSensitiveAssignmentName(raw string) bool {
	lower := strings.ToLower(strings.TrimSpace(raw))
	norm := normalizeKeyToken(lower)
	switch norm {
	case "pwd", "authorization", "jwt":
		return true
	}
	for _, suffix := range []string{"apikey", "accesskey", "secretkey", "privatekey", "signingkey", "token", "secret", "password", "passwd", "signature", "credential", "credentials"} {
		if strings.HasSuffix(norm, suffix) {
			return true
		}
	}
	return false
}
