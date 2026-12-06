package migrate

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

var (
	reRFC3339Time   = regexp.MustCompile(`\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?`)
	reClockTime     = regexp.MustCompile(`\b\d{2}:\d{2}:\d{2}(?:\.\d+)?\b`)
	reDuration      = regexp.MustCompile(`\b\d+(?:\.\d+)?\s*(?:ns|µs|us|ms|s)\b`)
	reTempPath      = regexp.MustCompile(`(?:/tmp|/var/folders|/private/var/folders)/[^\s:'",)\]]+`)
	reGoBuildTemp   = regexp.MustCompile(`go-build\d+`)
	reLoopbackPort  = regexp.MustCompile(`(?:127\.0\.0\.1|\[::1\]|localhost):\d+`)
	reHexAddress    = regexp.MustCompile(`0x[0-9a-fA-F]{6,}`)
	rePID           = regexp.MustCompile(`\bpid[=:\s]+\d+\b`)
	reGoroutineID   = regexp.MustCompile(`\bgoroutine\s+\d+\b`)
	reCoveragePct   = regexp.MustCompile(`\bcoverage:\s*\d+(?:\.\d+)?%`)
	reFDNumber      = regexp.MustCompile(`\bfd[=:\s]+\d+\b`)
	reMemorySize    = regexp.MustCompile(`(?i)\b\d+(?:\.\d+)?\s*(?:[kmgt]i?b|bytes?)\b`)
	reMultiSpace    = regexp.MustCompile(`[ \t]+`)
	reElapsedNumber = regexp.MustCompile(`(?i)elapsed[_a-z]*[=:\s]+\d+(?:\.\d+)?`)
)

// NormalizeFailureText strips volatile paths, timestamps, durations, ports, pointer addresses,
// goroutine IDs, coverage percentages, file descriptors, and byte sizes so logically identical
// failures across consecutive retries produce the same fingerprint.
func NormalizeFailureText(raw, repoRoot string) string {
	s := strings.ReplaceAll(raw, "\r\n", "\n")
	if repoRoot != "" {
		cleanRoot := filepath.Clean(repoRoot)
		s = strings.ReplaceAll(s, cleanRoot, "<REPO>")
		s = strings.ReplaceAll(s, filepath.ToSlash(cleanRoot), "<REPO>")
	}
	s = reRFC3339Time.ReplaceAllString(s, "<TIME>")
	s = reClockTime.ReplaceAllString(s, "<CLOCK>")
	s = reTempPath.ReplaceAllString(s, "<TMP>")
	s = reGoBuildTemp.ReplaceAllString(s, "go-build<N>")
	s = reLoopbackPort.ReplaceAllString(s, "127.0.0.1:<PORT>")
	s = reHexAddress.ReplaceAllString(s, "<ADDR>")
	s = rePID.ReplaceAllString(s, "pid=<PID>")
	s = reGoroutineID.ReplaceAllString(s, "goroutine <ID>")
	s = reCoveragePct.ReplaceAllString(s, "coverage: <PCT>%")
	s = reFDNumber.ReplaceAllString(s, "fd=<FD>")
	s = reMemorySize.ReplaceAllString(s, "<BYTES>")
	s = reElapsedNumber.ReplaceAllString(s, "elapsed=<DUR>")
	s = reDuration.ReplaceAllString(s, "<DUR>")

	lines := strings.Split(s, "\n")
	norm := make([]string, 0, len(lines))
	for _, line := range lines {
		trimmed := strings.TrimSpace(reMultiSpace.ReplaceAllString(line, " "))
		if trimmed != "" {
			norm = append(norm, trimmed)
		}
	}
	return strings.Join(norm, "\n")
}

// ComputeFailureFingerprint hashes normalized failure evidence across checks and runner errors.
// When a check carries untruncated rawOutput, that full output is hashed to prevent prefix collisions.
func ComputeFailureFingerprint(repoRoot string, checks []CheckResult, agentErr error) string {
	parts := []string{}
	if agentErr != nil {
		parts = append(parts, "agent_err:"+NormalizeFailureText(agentErr.Error(), repoRoot))
	}

	failedChecks := make([]CheckResult, 0, len(checks))
	for _, c := range checks {
		if !c.Passed {
			failedChecks = append(failedChecks, c)
		}
	}
	sort.Slice(failedChecks, func(i, j int) bool {
		if failedChecks[i].Name != failedChecks[j].Name {
			return failedChecks[i].Name < failedChecks[j].Name
		}
		return failedChecks[i].Command < failedChecks[j].Command
	})

	for _, c := range failedChecks {
		parts = append(parts, "check:"+c.Name)
		if c.Command != "" {
			parts = append(parts, "cmd:"+NormalizeFailureText(c.Command, repoRoot))
		}
		if len(c.Findings) > 0 {
			fLines := make([]string, 0, len(c.Findings))
			for _, f := range c.Findings {
				fLines = append(fLines, fmt.Sprintf("finding:%s:%s:%s:%s",
					f.RuleID, f.File, f.Fingerprint, NormalizeFailureText(f.Message, repoRoot)))
			}
			sort.Strings(fLines)
			parts = append(parts, fLines...)
		}
		if c.Error != "" {
			parts = append(parts, "err:"+NormalizeFailureText(c.Error, repoRoot))
		}
		outText := c.rawOutput
		if outText == "" {
			outText = c.Output
		}
		if outText != "" {
			parts = append(parts, "out:"+NormalizeFailureText(outText, repoRoot))
		}
	}

	sum := sha256.Sum256([]byte(strings.Join(parts, "\n")))
	return "fail-" + hex.EncodeToString(sum[:8])
}

// SummarizeFailure produces a short human-readable summary of failed checks for reports.
func SummarizeFailure(checks []CheckResult, agentErr error) string {
	reasons := []string{}
	if agentErr != nil {
		reasons = append(reasons, "agent: "+agentErr.Error())
	}
	for _, c := range checks {
		if c.Passed {
			continue
		}
		switch {
		case c.Error != "":
			reasons = append(reasons, fmt.Sprintf("%s: %s", c.Name, c.Error))
		case len(c.Findings) > 0:
			reasons = append(reasons, fmt.Sprintf("%s: %d finding(s)", c.Name, len(c.Findings)))
		default:
			reasons = append(reasons, c.Name+" failed")
		}
	}
	if len(reasons) == 0 {
		return ""
	}
	return strings.Join(reasons, "; ")
}
