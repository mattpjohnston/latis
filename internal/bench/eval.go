package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

type caseStatus string

const (
	statusPass  caseStatus = "PASS"
	statusXFail caseStatus = "XFAIL"
	statusXPass caseStatus = "XPASS"
	statusFail  caseStatus = "FAIL"
)

type findingKind string

const (
	kindRegression findingKind = "regression"
	kindCompat     findingKind = "compat"
)

type benchSpec struct {
	SchemaVersion int        `json:"schema_version"`
	Repo          string     `json:"repo"`
	Policy        string     `json:"policy"`
	BaseSHA       string     `json:"base_sha"`
	Flags         []string   `json:"flags"`
	Cases         []caseSpec `json:"cases"`
}

type caseSpec struct {
	PR          int           `json:"pr"`
	Branch      string        `json:"branch"`
	HeadSHA     string        `json:"head_sha"`
	GateStatus  string        `json:"gate_status"`
	ExitCode    int           `json:"exit_code"`
	Reason      string        `json:"reason"`
	XFail       bool          `json:"xfail,omitempty"`
	XFailReason string        `json:"xfail_reason,omitempty"`
	Findings    []findingSpec `json:"findings"`
}

type findingSpec struct {
	Kind        findingKind `json:"kind"`
	RuleID      string      `json:"rule_id"`
	File        string      `json:"file"`
	Count       int         `json:"count,omitempty"`
	Reason      string      `json:"reason"`
	XFail       bool        `json:"xfail,omitempty"`
	XFailReason string      `json:"xfail_reason,omitempty"`
}

type findingKey struct {
	Kind   findingKind
	RuleID string
	File   string
}

type actualFinding struct {
	RuleID string `json:"rule_id"`
	File   string `json:"file"`
}

type actualDiff struct {
	GateStatus   string          `json:"gate_status"`
	Regressions  []actualFinding `json:"regressions"`
	CompatIssues []actualFinding `json:"compat_issues"`
	ExitCode     int             `json:"-"`
}

type caseReport struct {
	Case               caseSpec
	Status             caseStatus
	ActualGateStatus   string
	ActualExitCode     int
	ActualFindingCount int
	Diffs              []string
	XFails             []string
	XPasses            []string
}

type findingExpectation struct {
	reqCount    int
	xfailCount  int
	xfailReason string
}

func loadSpec(path string) (benchSpec, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return benchSpec{}, fmt.Errorf("read expected file %s: %w", path, err)
	}
	var spec benchSpec
	if err := json.Unmarshal(data, &spec); err != nil {
		return benchSpec{}, fmt.Errorf("parse expected file %s: %w", path, err)
	}
	for i := range spec.Cases {
		for j := range spec.Cases[i].Findings {
			if spec.Cases[i].Findings[j].Count == 0 {
				spec.Cases[i].Findings[j].Count = 1
			}
			spec.Cases[i].Findings[j].File = filepath.ToSlash(spec.Cases[i].Findings[j].File)
		}
	}
	if err := validateSpec(spec); err != nil {
		return benchSpec{}, fmt.Errorf("validate expected file %s: %w", path, err)
	}
	return spec, nil
}

func validateSpec(spec benchSpec) error {
	if spec.SchemaVersion != 1 {
		return fmt.Errorf("unsupported schema_version %d (want 1)", spec.SchemaVersion)
	}
	if strings.TrimSpace(spec.Repo) == "" {
		return errors.New("repo is required")
	}
	if strings.TrimSpace(spec.Policy) == "" {
		return errors.New("policy is required")
	}
	if strings.TrimSpace(spec.BaseSHA) == "" {
		return errors.New("base_sha is required")
	}
	if len(spec.Cases) == 0 {
		return errors.New("at least one PR case is required")
	}
	seenPR := map[int]bool{}
	for _, c := range spec.Cases {
		if err := validateCase(c, seenPR); err != nil {
			return err
		}
	}
	return nil
}

func validateCase(c caseSpec, seenPR map[int]bool) error {
	if c.PR <= 0 {
		return fmt.Errorf("invalid pr number %d", c.PR)
	}
	if seenPR[c.PR] {
		return fmt.Errorf("duplicate pr number %d", c.PR)
	}
	seenPR[c.PR] = true
	if strings.TrimSpace(c.Branch) == "" {
		return fmt.Errorf("pr #%d: branch is required", c.PR)
	}
	if strings.TrimSpace(c.HeadSHA) == "" {
		return fmt.Errorf("pr #%d: head_sha is required", c.PR)
	}
	if c.GateStatus != "PASS" && c.GateStatus != "FAIL" {
		return fmt.Errorf("pr #%d: invalid gate_status %q (want PASS or FAIL)", c.PR, c.GateStatus)
	}
	if c.ExitCode < 0 {
		return fmt.Errorf("pr #%d: invalid exit_code %d", c.PR, c.ExitCode)
	}
	if strings.TrimSpace(c.Reason) == "" {
		return fmt.Errorf("pr #%d: reason is required", c.PR)
	}
	if c.XFail && strings.TrimSpace(c.XFailReason) == "" {
		return fmt.Errorf("pr #%d: xfail_reason is required when xfail is true", c.PR)
	}

	type dupKey struct {
		key   findingKey
		xfail bool
	}
	seenFindings := map[dupKey]bool{}
	for _, f := range c.Findings {
		if f.Kind != kindRegression && f.Kind != kindCompat {
			return fmt.Errorf("pr #%d: invalid finding kind %q (want regression or compat)", c.PR, f.Kind)
		}
		if strings.TrimSpace(f.RuleID) == "" {
			return fmt.Errorf("pr #%d: finding rule_id is required", c.PR)
		}
		if strings.TrimSpace(f.File) == "" {
			return fmt.Errorf("pr #%d: finding file is required", c.PR)
		}
		if f.Count <= 0 {
			return fmt.Errorf("pr #%d: finding count must be >= 1", c.PR)
		}
		if strings.TrimSpace(f.Reason) == "" {
			return fmt.Errorf("pr #%d: finding %s %s reason is required", c.PR, f.RuleID, f.File)
		}
		if f.XFail && strings.TrimSpace(f.XFailReason) == "" {
			return fmt.Errorf("pr #%d: finding %s %s requires xfail_reason when xfail is true", c.PR, f.RuleID, f.File)
		}
		dk := dupKey{
			key:   findingKey{Kind: f.Kind, RuleID: f.RuleID, File: filepath.ToSlash(f.File)},
			xfail: f.XFail,
		}
		if seenFindings[dk] {
			return fmt.Errorf("pr #%d: duplicate finding expectation for %s %s %s (xfail=%t)", c.PR, f.Kind, f.RuleID, f.File, f.XFail)
		}
		seenFindings[dk] = true
	}
	return nil
}

func evaluateCase(c caseSpec, actual actualDiff) caseReport {
	rep := caseReport{
		Case:               c,
		ActualGateStatus:   actual.GateStatus,
		ActualExitCode:     actual.ExitCode,
		ActualFindingCount: len(actual.Regressions) + len(actual.CompatIssues),
	}

	actualCounts := map[findingKey]int{}
	for _, f := range actual.Regressions {
		k := findingKey{Kind: kindRegression, RuleID: f.RuleID, File: filepath.ToSlash(f.File)}
		actualCounts[k]++
	}
	for _, f := range actual.CompatIssues {
		k := findingKey{Kind: kindCompat, RuleID: f.RuleID, File: filepath.ToSlash(f.File)}
		actualCounts[k]++
	}

	expectedMap := map[findingKey]*findingExpectation{}
	for _, f := range c.Findings {
		k := findingKey{Kind: f.Kind, RuleID: f.RuleID, File: filepath.ToSlash(f.File)}
		exp, ok := expectedMap[k]
		if !ok {
			exp = &findingExpectation{}
			expectedMap[k] = exp
		}
		count := f.Count
		if count == 0 {
			count = 1
		}
		if f.XFail {
			exp.xfailCount += count
			exp.xfailReason = f.XFailReason
		} else {
			exp.reqCount += count
		}
	}

	var verdictDiffs []string
	if actual.GateStatus != c.GateStatus {
		verdictDiffs = append(verdictDiffs,
			fmt.Sprintf("- expected gate_status: %s", c.GateStatus),
			fmt.Sprintf("+ actual   gate_status: %s", actual.GateStatus),
		)
	}
	if actual.ExitCode != c.ExitCode {
		verdictDiffs = append(verdictDiffs,
			fmt.Sprintf("- expected exit_code:   %d", c.ExitCode),
			fmt.Sprintf("+ actual   exit_code:   %d", actual.ExitCode),
		)
	}

	allKeys := collectSortedKeys(expectedMap, actualCounts)
	var findingDiffs []string
	for _, k := range allKeys {
		actCount := actualCounts[k]
		exp := expectedMap[k]
		if exp == nil {
			findingDiffs = append(findingDiffs,
				fmt.Sprintf("- expected finding:     %s %s %s (count=0)", k.Kind, k.RuleID, k.File),
				fmt.Sprintf("+ actual   finding:     %s %s %s (count=%d)", k.Kind, k.RuleID, k.File, actCount),
			)
			continue
		}
		if exp.xfailCount == 0 {
			if actCount != exp.reqCount {
				findingDiffs = append(findingDiffs,
					fmt.Sprintf("- expected finding:     %s %s %s (count=%d)", k.Kind, k.RuleID, k.File, exp.reqCount),
					fmt.Sprintf("+ actual   finding:     %s %s %s (count=%d)", k.Kind, k.RuleID, k.File, actCount),
				)
			}
			continue
		}

		totalExpected := exp.reqCount + exp.xfailCount
		switch {
		case actCount < exp.reqCount:
			findingDiffs = append(findingDiffs,
				fmt.Sprintf("- expected finding:     %s %s %s (required count>=%d)", k.Kind, k.RuleID, k.File, exp.reqCount),
				fmt.Sprintf("+ actual   finding:     %s %s %s (count=%d)", k.Kind, k.RuleID, k.File, actCount),
			)
		case actCount < totalExpected:
			rep.XFails = append(rep.XFails,
				fmt.Sprintf("xfail %s %s %s (expected +%d, got %d): %s", k.Kind, k.RuleID, k.File, exp.xfailCount, actCount-exp.reqCount, exp.xfailReason),
			)
		case actCount == totalExpected:
			rep.XPasses = append(rep.XPasses,
				fmt.Sprintf("xpass %s %s %s (now caught with count=%d; remove xfail in testdata/bench/expected.json to promote)", k.Kind, k.RuleID, k.File, actCount),
			)
		default:
			findingDiffs = append(findingDiffs,
				fmt.Sprintf("- expected finding:     %s %s %s (max count=%d)", k.Kind, k.RuleID, k.File, totalExpected),
				fmt.Sprintf("+ actual   finding:     %s %s %s (count=%d)", k.Kind, k.RuleID, k.File, actCount),
			)
		}
	}

	if c.XFail {
		combined := make([]string, 0, len(verdictDiffs)+len(findingDiffs))
		combined = append(combined, verdictDiffs...)
		combined = append(combined, findingDiffs...)
		if len(combined) > 0 {
			rep.XFails = append(rep.XFails, fmt.Sprintf("xfail pr #%d: %s", c.PR, c.XFailReason))
			rep.XFails = append(rep.XFails, combined...)
		} else {
			rep.XPasses = append(rep.XPasses, fmt.Sprintf("xpass pr #%d: expected result now matches; remove xfail in testdata/bench/expected.json to promote", c.PR))
		}
	} else {
		rep.Diffs = append(rep.Diffs, verdictDiffs...)
		rep.Diffs = append(rep.Diffs, findingDiffs...)
	}

	switch {
	case len(rep.Diffs) > 0:
		rep.Status = statusFail
	case len(rep.XPasses) > 0:
		rep.Status = statusXPass
	case len(rep.XFails) > 0:
		rep.Status = statusXFail
	default:
		rep.Status = statusPass
	}
	return rep
}

func collectSortedKeys(expected map[findingKey]*findingExpectation, actual map[findingKey]int) []findingKey {
	seen := make(map[findingKey]bool, len(expected)+len(actual))
	keys := make([]findingKey, 0, len(expected)+len(actual))
	for k := range expected {
		if !seen[k] {
			seen[k] = true
			keys = append(keys, k)
		}
	}
	for k := range actual {
		if !seen[k] {
			seen[k] = true
			keys = append(keys, k)
		}
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].Kind != keys[j].Kind {
			return keys[i].Kind < keys[j].Kind
		}
		if keys[i].RuleID != keys[j].RuleID {
			return keys[i].RuleID < keys[j].RuleID
		}
		return keys[i].File < keys[j].File
	})
	return keys
}

func summarize(reports []caseReport) (pass, xfail, xpass, fail int) {
	for _, r := range reports {
		switch r.Status {
		case statusPass:
			pass++
		case statusXFail:
			xfail++
		case statusXPass:
			xpass++
		case statusFail:
			fail++
		}
	}
	return pass, xfail, xpass, fail
}

func shortSHA(sha string) string {
	if len(sha) > 8 {
		return sha[:8]
	}
	return sha
}

func formatReport(spec benchSpec, benchSource string, reports []caseReport) string {
	var b strings.Builder
	fmt.Fprintf(&b, "latis bench: repo=%s base=%s policy=%s source=%s\n",
		spec.Repo, shortSHA(spec.BaseSHA), spec.Policy, benchSource)

	for _, r := range reports {
		tag := fmt.Sprintf("[%s]", r.Status)
		fmt.Fprintf(&b, "%-7s PR #%d %s (%s) gate=%s exit=%d findings=%d\n",
			tag, r.Case.PR, r.Case.Branch, shortSHA(r.Case.HeadSHA),
			r.ActualGateStatus, r.ActualExitCode, r.ActualFindingCount)
		for _, line := range r.Diffs {
			fmt.Fprintf(&b, "        %s\n", line)
		}
		for _, line := range r.XFails {
			fmt.Fprintf(&b, "        %s\n", line)
		}
		for _, line := range r.XPasses {
			fmt.Fprintf(&b, "        %s\n", line)
		}
	}

	pass, xfail, xpass, fail := summarize(reports)
	fmt.Fprintf(&b, "Summary: %d pass, %d xfail, %d xpass, %d fail (total %d)\n",
		pass, xfail, xpass, fail, len(reports))
	return b.String()
}
