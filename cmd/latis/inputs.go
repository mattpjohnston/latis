package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/plan"
)

var (
	findingFingerprintPattern = regexp.MustCompile(`^latis-[0-9a-f]{16}$`)
	ruleIDPattern             = regexp.MustCompile(`^(?i:LATIS-[A-Z]+-[0-9*]+)$`)
)

func requireDirectory(label, path string) error {
	info, err := os.Stat(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return fmt.Errorf("%s %q does not exist (expected a repository directory)", label, path)
	case err != nil:
		return fmt.Errorf("%s %q is not accessible: %w", label, path, err)
	case !info.IsDir():
		return fmt.Errorf("%s %q must be an existing directory", label, path)
	}
	return nil
}

// parseFindingFingerprint accepts only fingerprints a scan can produce, so ledger entries
// that could never match a finding fail loudly instead of being saved.
func parseFindingFingerprint(raw string) (model.Fingerprint, error) {
	fp := strings.TrimSpace(raw)
	switch {
	case findingFingerprintPattern.MatchString(fp):
		return model.Fingerprint(fp), nil
	case strings.EqualFold(fp, "latis-xxxxxxxx"):
		return "", fmt.Errorf("--fingerprint %q is a documentation placeholder; copy a fingerprint from 'latis scan --json=false'", fp)
	case ruleIDPattern.MatchString(fp):
		return "", fmt.Errorf("--fingerprint %q is a rule ID, not a finding fingerprint; copy a fingerprint from 'latis scan --json=false' (pass rule IDs via --rule)", fp)
	default:
		return "", fmt.Errorf("invalid --fingerprint %q (expected latis- followed by 16 lowercase hex digits; copy one from 'latis scan --json=false')", fp)
	}
}

// rejectPastExpiry reports expiry dates that have already passed. A bare date stays valid
// through the end of that UTC day. Malformed values are left to ledger validation.
func rejectPastExpiry(raw string, now time.Time) error {
	now = now.UTC()
	if day, err := time.Parse(time.DateOnly, raw); err == nil {
		if raw < now.Format(time.DateOnly) {
			return fmt.Errorf("--expires %s is in the past (today is %s UTC)", day.Format(time.DateOnly), now.Format(time.DateOnly))
		}
		return nil
	}
	if ts, err := time.Parse(time.RFC3339, raw); err == nil && ts.Before(now) {
		return fmt.Errorf("--expires %s is in the past (now is %s)", raw, now.Format(time.RFC3339))
	}
	return nil
}

type outputPath struct {
	flag string
	path string
}

// rejectCollidingOutputs reports two output flags that would overwrite the same file.
func rejectCollidingOutputs(outs ...outputPath) error {
	for i, a := range outs {
		for _, b := range outs[i+1:] {
			if a.path != "" && b.path != "" && sameOutputPath(a.path, b.path) {
				return fmt.Errorf("%s and %s must not point to the same file", a.flag, b.flag)
			}
		}
	}
	return nil
}

func sameOutputPath(a, b string) bool {
	aInfo, aErr := os.Stat(a)
	bInfo, bErr := os.Stat(b)
	if aErr == nil && bErr == nil && os.SameFile(aInfo, bInfo) {
		return true
	}
	return resolveProspectivePath(a, 40) == resolveProspectivePath(b, 40)
}

// dedupeInputFiles drops paths that resolve to an already listed file, keeping the first
// spelling, and returns the dropped ones.
func dedupeInputFiles(paths []string) (unique, dropped []string) {
	seen := make(map[string]bool, len(paths))
	for _, p := range paths {
		key := resolveProspectivePath(p, 40)
		if seen[key] {
			dropped = append(dropped, p)
			continue
		}
		seen[key] = true
		unique = append(unique, p)
	}
	return unique, dropped
}

// isGitRefError reports whether err means the requested refs or range could not be resolved,
// as opposed to a failure while evaluating them.
func isGitRefError(err error) bool {
	msg := err.Error()
	return slices.ContainsFunc([]string{
		"resolve base tree ", "resolve head tree ",
		"resolve base ref ", "resolve head ref ",
		"invalid git range ", "invalid base ref ", "invalid head ref ",
	}, func(prefix string) bool { return strings.HasPrefix(msg, prefix) })
}

// checkPlanFile validates a --plan file before any step runs and returns a warning when the
// plan was built from a different revision. Unreadable or malformed files are left to the
// plan loader, which owns those errors.
func checkPlanFile(ctx context.Context, repo, planPath string) (warning string, err error) {
	if planPath == "" {
		return "", nil
	}
	loaded, loadErr := plan.LoadFile(planPath)
	if loadErr != nil {
		if errors.Is(loadErr, plan.ErrInvalidPlan) {
			return "", loadErr
		}
		return "", nil //nolint:nilerr // 2026-12-27: the plan loader reports read/JSON errors with its own exit code
	}
	head := repoHeadSHA(ctx, repo)
	if loaded.CommitSHA != "" && head != "" && loaded.CommitSHA != head {
		return fmt.Sprintf("warning: --plan %s was built at commit %s, but the repository HEAD is %s", planPath, model.SanitizeDisplayText(loaded.CommitSHA), head), nil
	}
	return "", nil
}
