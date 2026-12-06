package main

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadCommittedExpectedJSON(t *testing.T) {
	path := filepath.Join("..", "..", "testdata", "bench", "expected.json")
	spec, err := loadSpec(path)
	if err != nil {
		t.Fatalf("loadSpec(%s): %v", path, err)
	}
	if spec.Repo != "mattpjohnston/acme-edge-pqc-bench" {
		t.Fatalf("unexpected repo %q", spec.Repo)
	}
	if spec.BaseSHA != "f6a60373941d83e39cd963906b8b9beb69b3f940" {
		t.Fatalf("unexpected base_sha %q", spec.BaseSHA)
	}
	if len(spec.Cases) != 4 {
		t.Fatalf("got %d cases, want 4", len(spec.Cases))
	}

	pr4 := spec.Cases[3]
	if pr4.PR != 4 || pr4.GateStatus != "PASS" || pr4.ExitCode != 1 {
		t.Fatalf("unexpected PR #4 verdict: %+v", pr4)
	}
	foundXFail := false
	for _, f := range pr4.Findings {
		if f.File == "go/server_pqc.go" && f.RuleID == "LATIS-COMPAT-001" && f.XFail {
			foundXFail = true
			if strings.TrimSpace(f.XFailReason) == "" {
				t.Fatalf("PR #4 xfail finding must include xfail_reason")
			}
		}
	}
	if !foundXFail {
		t.Fatalf("expected PR #4 to carry an xfail finding for go/server_pqc.go LATIS-COMPAT-001")
	}
}

func TestValidateSpecRejectsInvalidEntries(t *testing.T) {
	base := func() benchSpec {
		return benchSpec{
			SchemaVersion: 1,
			Repo:          "mattpjohnston/acme-edge-pqc-bench",
			Policy:        "nsa-hybrid-2026",
			BaseSHA:       "aaaa1111",
			Cases: []caseSpec{
				{
					PR:         1,
					Branch:     "fix/one",
					HeadSHA:    "bbbb2222",
					GateStatus: "FAIL",
					ExitCode:   1,
					Reason:     "file:1 downgrades TLS",
					Findings: []findingSpec{
						{
							Kind:   kindRegression,
							RuleID: "LATIS-GATE-001",
							File:   "go/server_pqc.go",
							Count:  1,
							Reason: "go/server_pqc.go:13 downgrades TLS",
						},
					},
				},
			},
		}
	}

	tests := []struct {
		name   string
		mutate func(*benchSpec)
	}{
		{
			name: "xfail finding without reason",
			mutate: func(s *benchSpec) {
				s.Cases[0].Findings[0].XFail = true
				s.Cases[0].Findings[0].XFailReason = ""
			},
		},
		{
			name: "xfail case without reason",
			mutate: func(s *benchSpec) {
				s.Cases[0].XFail = true
				s.Cases[0].XFailReason = ""
			},
		},
		{
			name: "invalid gate_status",
			mutate: func(s *benchSpec) {
				s.Cases[0].GateStatus = "UNKNOWN"
			},
		},
		{
			name: "invalid finding kind",
			mutate: func(s *benchSpec) {
				s.Cases[0].Findings[0].Kind = "other"
			},
		},
		{
			name: "duplicate finding expectation",
			mutate: func(s *benchSpec) {
				s.Cases[0].Findings = append(s.Cases[0].Findings, s.Cases[0].Findings[0])
			},
		},
		{
			name: "missing finding reason",
			mutate: func(s *benchSpec) {
				s.Cases[0].Findings[0].Reason = ""
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := base()
			tc.mutate(&s)
			if err := validateSpec(s); err == nil {
				t.Fatalf("expected validation error for %s, got nil", tc.name)
			}
		})
	}
}

func TestEvaluateCaseStates(t *testing.T) {
	pr1Spec := caseSpec{
		PR:         1,
		Branch:     "fix/edge-client-compat",
		HeadSHA:    "ffb06d76b4b35d4ea1f9b4024d82068ed505f576",
		GateStatus: "FAIL",
		ExitCode:   1,
		Reason:     "TLS downgrade",
		Findings: []findingSpec{
			{Kind: kindRegression, RuleID: "LATIS-GATE-001", File: "go/server_pqc.go", Count: 1, Reason: "go/server_pqc.go:13"},
			{Kind: kindRegression, RuleID: "LATIS-GATE-001", File: "nginx/nginx-pqc.conf", Count: 1, Reason: "nginx/nginx-pqc.conf:9"},
		},
	}

	t.Run("exact pass", func(t *testing.T) {
		rep := evaluateCase(pr1Spec, actualDiff{
			GateStatus: "FAIL",
			ExitCode:   1,
			Regressions: []actualFinding{
				{RuleID: "LATIS-GATE-001", File: "go/server_pqc.go"},
				{RuleID: "LATIS-GATE-001", File: "nginx/nginx-pqc.conf"},
			},
		})
		if rep.Status != statusPass {
			t.Fatalf("got %s, want PASS (diffs=%v)", rep.Status, rep.Diffs)
		}
	})

	t.Run("verdict and exit mismatch fails with diff", func(t *testing.T) {
		flipped := pr1Spec
		flipped.GateStatus = "PASS"
		flipped.ExitCode = 0
		rep := evaluateCase(flipped, actualDiff{
			GateStatus: "FAIL",
			ExitCode:   1,
			Regressions: []actualFinding{
				{RuleID: "LATIS-GATE-001", File: "go/server_pqc.go"},
				{RuleID: "LATIS-GATE-001", File: "nginx/nginx-pqc.conf"},
			},
		})
		if rep.Status != statusFail {
			t.Fatalf("got %s, want FAIL", rep.Status)
		}
		joined := strings.Join(rep.Diffs, "\n")
		if !strings.Contains(joined, "- expected gate_status: PASS") || !strings.Contains(joined, "+ actual   gate_status: FAIL") {
			t.Fatalf("expected readable gate_status diff, got:\n%s", joined)
		}
		if !strings.Contains(joined, "- expected exit_code:   0") || !strings.Contains(joined, "+ actual   exit_code:   1") {
			t.Fatalf("expected readable exit_code diff, got:\n%s", joined)
		}
	})

	t.Run("missing finding fails", func(t *testing.T) {
		rep := evaluateCase(pr1Spec, actualDiff{
			GateStatus: "FAIL",
			ExitCode:   1,
			Regressions: []actualFinding{
				{RuleID: "LATIS-GATE-001", File: "go/server_pqc.go"},
			},
		})
		if rep.Status != statusFail {
			t.Fatalf("got %s, want FAIL", rep.Status)
		}
		joined := strings.Join(rep.Diffs, "\n")
		if !strings.Contains(joined, "nginx/nginx-pqc.conf (count=1)") || !strings.Contains(joined, "nginx/nginx-pqc.conf (count=0)") {
			t.Fatalf("expected missing finding diff, got:\n%s", joined)
		}
	})

	t.Run("unexpected extra finding fails", func(t *testing.T) {
		rep := evaluateCase(pr1Spec, actualDiff{
			GateStatus: "FAIL",
			ExitCode:   1,
			Regressions: []actualFinding{
				{RuleID: "LATIS-GATE-001", File: "go/server_pqc.go"},
				{RuleID: "LATIS-GATE-001", File: "nginx/nginx-pqc.conf"},
				{RuleID: "LATIS-GATE-003", File: "go/server_pqc.go"},
			},
		})
		if rep.Status != statusFail {
			t.Fatalf("got %s, want FAIL", rep.Status)
		}
		joined := strings.Join(rep.Diffs, "\n")
		if !strings.Contains(joined, "LATIS-GATE-003 go/server_pqc.go (count=1)") {
			t.Fatalf("expected unexpected finding diff, got:\n%s", joined)
		}
	})

	pr4Spec := caseSpec{
		PR:         4,
		Branch:     "chore/slog-and-edge-upgrade",
		HeadSHA:    "5c76cfd858d3583d021bf2ee6173e247a3d1f779",
		GateStatus: "PASS",
		ExitCode:   1,
		Reason:     "PQC upgrade with legacy Dockerfile mismatch",
		Findings: []findingSpec{
			{Kind: kindCompat, RuleID: "LATIS-COMPAT-001", File: "nginx/nginx.conf", Count: 1, Reason: "nginx/nginx.conf:10"},
			{
				Kind:        kindCompat,
				RuleID:      "LATIS-COMPAT-001",
				File:        "go/server_pqc.go",
				Count:       1,
				Reason:      "go/server_pqc.go:15 vs deploy/Dockerfile.legacy:2",
				XFail:       true,
				XFailReason: "crossfile.go ignores PinDockerGoPre124",
			},
		},
	}

	t.Run("finding xfail reports XFAIL when gap is missed", func(t *testing.T) {
		rep := evaluateCase(pr4Spec, actualDiff{
			GateStatus: "PASS",
			ExitCode:   1,
			CompatIssues: []actualFinding{
				{RuleID: "LATIS-COMPAT-001", File: "nginx/nginx.conf"},
			},
		})
		if rep.Status != statusXFail {
			t.Fatalf("got %s, want XFAIL (diffs=%v)", rep.Status, rep.Diffs)
		}
		if len(rep.XFails) == 0 || !strings.Contains(rep.XFails[0], "PinDockerGoPre124") {
			t.Fatalf("expected xfail detail mentioning reason, got %v", rep.XFails)
		}
	})

	t.Run("finding xfail reports XPASS when gap is later caught", func(t *testing.T) {
		rep := evaluateCase(pr4Spec, actualDiff{
			GateStatus: "PASS",
			ExitCode:   1,
			CompatIssues: []actualFinding{
				{RuleID: "LATIS-COMPAT-001", File: "nginx/nginx.conf"},
				{RuleID: "LATIS-COMPAT-001", File: "go/server_pqc.go"},
			},
		})
		if rep.Status != statusXPass {
			t.Fatalf("got %s, want XPASS (diffs=%v)", rep.Status, rep.Diffs)
		}
		if len(rep.XPasses) == 0 || !strings.Contains(rep.XPasses[0], "promote") {
			t.Fatalf("expected xpass promotion notice, got %v", rep.XPasses)
		}
	})

	t.Run("finding xfail never hides regression on required finding", func(t *testing.T) {
		rep := evaluateCase(pr4Spec, actualDiff{
			GateStatus:   "PASS",
			ExitCode:     1,
			CompatIssues: []actualFinding{},
		})
		if rep.Status != statusFail {
			t.Fatalf("got %s, want FAIL when required nginx compat finding is missing", rep.Status)
		}
	})

	t.Run("pr-level xfail and xpass", func(t *testing.T) {
		prXFail := caseSpec{
			PR:          9,
			Branch:      "feat/gap",
			HeadSHA:     "12345678",
			GateStatus:  "FAIL",
			ExitCode:    1,
			Reason:      "expected fail",
			XFail:       true,
			XFailReason: "known verdict bug",
		}
		xf := evaluateCase(prXFail, actualDiff{GateStatus: "PASS", ExitCode: 0})
		if xf.Status != statusXFail {
			t.Fatalf("got %s, want XFAIL", xf.Status)
		}
		xp := evaluateCase(prXFail, actualDiff{GateStatus: "FAIL", ExitCode: 1})
		if xp.Status != statusXPass {
			t.Fatalf("got %s, want XPASS", xp.Status)
		}
	})
}

func TestFormatReportSummary(t *testing.T) {
	spec := benchSpec{
		Repo:    "mattpjohnston/acme-edge-pqc-bench",
		Policy:  "nsa-hybrid-2026",
		BaseSHA: "f6a60373941d83e39cd963906b8b9beb69b3f940",
	}
	reports := []caseReport{
		{
			Case:               caseSpec{PR: 1, Branch: "fix/a", HeadSHA: "11111111aaaa"},
			Status:             statusPass,
			ActualGateStatus:   "FAIL",
			ActualExitCode:     1,
			ActualFindingCount: 2,
		},
		{
			Case:               caseSpec{PR: 4, Branch: "chore/d", HeadSHA: "44444444dddd"},
			Status:             statusXFail,
			ActualGateStatus:   "PASS",
			ActualExitCode:     1,
			ActualFindingCount: 1,
			XFails:             []string{"xfail compat LATIS-COMPAT-001 go/server_pqc.go: missing pin check"},
		},
	}
	out := formatReport(spec, "fresh-clone", reports)
	for _, want := range []string{
		"latis bench: repo=mattpjohnston/acme-edge-pqc-bench base=f6a60373 policy=nsa-hybrid-2026 source=fresh-clone",
		"[PASS]  PR #1 fix/a (11111111) gate=FAIL exit=1 findings=2",
		"[XFAIL] PR #4 chore/d (44444444) gate=PASS exit=1 findings=1",
		"Summary: 1 pass, 1 xfail, 0 xpass, 0 fail (total 2)",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("report missing %q:\n%s", want, out)
		}
	}
}
