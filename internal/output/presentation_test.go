package output_test

import (
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/output"
	"github.com/mattpjohnston/latis/internal/plan"
	"github.com/mattpjohnston/latis/internal/policy"
)

func wrapToWidth(s string, width int) string {
	var out strings.Builder
	for _, line := range strings.Split(s, "\n") {
		runes := []rune(line)
		if len(runes) <= width {
			out.WriteString(line + "\n")
			continue
		}
		for len(runes) > width {
			out.WriteString(string(runes[:width]) + "\n")
			runes = runes[width:]
		}
		if len(runes) > 0 {
			out.WriteString(string(runes) + "\n")
		}
	}
	return out.String()
}

// unwrapProse undoes soft wrapping and drops code-span delimiters so assertions can match phrases.
func unwrapProse(s string) string {
	return strings.Join(strings.Fields(strings.ReplaceAll(s, "`", "")), " ")
}

func assertNoANSIOrEmptyCode(t *testing.T, label, s string) {
	t.Helper()
	if strings.Contains(s, "\x1b[") {
		t.Errorf("%s contains ANSI escape sequence", label)
	}
	if strings.Contains(s, " `` ") || strings.Contains(s, "|``|") {
		t.Errorf("%s contains empty code span:\n%s", label, s)
	}
}

func assertNoEmptyCodeSpan(t *testing.T, label, s string) {
	t.Helper()
	if strings.Contains(s, "\x1b[") {
		t.Errorf("%s contains ANSI escape sequence", label)
	}
	// Normal fixtures with no literal backticks must never emit adjacent backticks.
	if strings.Contains(s, "``") {
		t.Errorf("%s contains empty code span ``:\n%s", label, s)
	}
}

func assertTableRowsMaxWidth(t *testing.T, label, md string, maxWidth int) {
	t.Helper()
	for i, line := range strings.Split(md, "\n") {
		if strings.HasPrefix(line, "|") && utf8.RuneCountInString(line) > maxWidth {
			t.Errorf("%s line %d table row width %d > %d: %s", label, i+1, utf8.RuneCountInString(line), maxWidth, line)
		}
	}
}

func sampleDiffResult() *model.DiffResult {
	res := &model.DiffResult{
		Repo:         "acme/edge-gateway",
		Policy:       string(policy.ProfileNSAHybrid2026),
		Range:        "main..HEAD",
		ElapsedMS:    12.4,
		GateStatus:   model.GateFail,
		ChangedFiles: []string{"deploy/nginx.conf", "deploy/Dockerfile"},
		Regressions: []model.Finding{
			{
				Fingerprint:       "latis-aaaa1111bbbb2222",
				SourceFingerprint: "latis-eeee5555ffff6666",
				OccurrenceID:      "occ-1234567890abcdef",
				RuleID:            policy.RuleGateTLSDowngrade,
				File:              "deploy/nginx.conf",
				Line:              9,
				Message:           "PQC TLS key exchange (X25519MLKEM768 | SecP384r1MLKEM1024) removed in deploy/nginx.conf",
				Remediation:       "Preserve `X25519MLKEM768` | `SecP384r1MLKEM1024` as the preferred group.",
				Severity:          model.SeverityError,
				Posture:           model.PostureQuantumVulnerable,
				AuditStatus:       model.AuditConfirmed,
				EvidenceSource:    model.EvidenceStatic,
			},
		},
		CompatIssues: []model.Finding{
			{
				Fingerprint: "latis-cccc3333dddd4444",
				RuleID:      policy.RuleCompatMismatch,
				File:        "deploy/nginx.conf",
				Line:        1,
				Message:     "Cross-file runtime mismatch: PQC proxy config (deploy/nginx.conf) requires OpenSSL >= 3.5, but container manifest (deploy/Dockerfile) pins OpenSSL < 3.5.",
				Remediation: "Upgrade deploy/Dockerfile to OpenSSL >= 3.5.",
				Severity:    model.SeverityError,
				Posture:     model.PostureQuantumVulnerable,
			},
		},
	}
	res.ComputeDecision(true)
	return res
}

func TestPresentationContinuityAndNarrowWidths(t *testing.T) {
	scan := canonicalGoldenScanResult()
	remPlan := plan.Build(scan, "main")
	scanText := output.RenderScanText(scan)
	planMD := plan.RenderMarkdown(remPlan)

	assertNoEmptyCodeSpan(t, "RenderScanText", scanText)
	assertNoEmptyCodeSpan(t, "plan.RenderMarkdown", planMD)
	assertTableRowsMaxWidth(t, "plan_markdown", planMD, 80)

	// Verify revision, rule ID, location, fingerprint, and remediation survive scan -> plan handoff.
	for _, token := range []string{
		scan.CommitSHA,
		"latis-1111111111111111",
		"latis-2222222222222222",
		"latis-3333333333333333",
		"latis-4444444444444444",
		"latis-5555555555555555",
		"latis-6666666666666666",
		"certs/legacy.pem",
		"go.mod:3",
		"infra/ssh/sshd_config:12",
		"Upgrade go.mod to go 1.24 or newer.",
	} {
		if !strings.Contains(scanText, token) {
			t.Errorf("RenderScanText missing %q:\n%s", token, scanText)
		}
		if !strings.Contains(planMD, token) {
			t.Errorf("plan.RenderMarkdown missing %q:\n%s", token, planMD)
		}
	}
	if strings.Contains(scanText, "certs/legacy.pem:0") || strings.Contains(planMD, "certs/legacy.pem:0") {
		t.Errorf("line-0 finding must omit :0 suffix")
	}
	if !strings.Contains(planMD, "- Revision: `"+scan.CommitSHA+"`") {
		t.Errorf("plan.RenderMarkdown missing full CommitSHA revision line:\n%s", planMD)
	}
	if !strings.Contains(planMD, "Action required: 5 steps (6 actionable findings)") {
		t.Errorf("plan.RenderMarkdown missing leading decision line:\n%s", planMD)
	}
	if !strings.Contains(scanText, "Findings: 6 active (5 errors, 1 warning)") {
		t.Errorf("RenderScanText missing leading decision/count line:\n%s", scanText)
	}

	diffRes := sampleDiffResult()
	diffText := output.RenderDiffText(diffRes)
	prMD := output.RenderPRMarkdown(diffRes)

	assertNoEmptyCodeSpan(t, "RenderDiffText", diffText)
	assertNoEmptyCodeSpan(t, "RenderPRMarkdown", prMD)
	assertTableRowsMaxWidth(t, "pr_comment", prMD, 80)

	for _, token := range []string{
		"Latis PQC gate: FAIL (1 regression, 1 compatibility warning)",
		"acme/edge-gateway",
		"main..HEAD",
		"nsa-hybrid-2026",
		"LATIS-GATE-001",
		"deploy/nginx.conf:9",
		"latis-aaaa1111bbbb2222",
		"confirmed (static)",
		"LATIS-COMPAT-001",
		"deploy/nginx.conf:1",
		"latis-cccc3333dddd4444",
		"not a LATIS-GATE-* regression fingerprint",
		"underlying scan finding fingerprint",
		"--fingerprint latis-eeee5555ffff6666 --status false_positive --reason",
		"Occurrence: occ-1234567890abcdef",
	} {
		// PR comment wraps LATIS-GATE-* in backticks; match normalized text for shared assertions.
		normDiff := unwrapProse(diffText)
		normPR := strings.ReplaceAll(prMD, "`", "")
		if !strings.Contains(normDiff, token) {
			t.Errorf("RenderDiffText missing %q:\n%s", token, diffText)
		}
		if !strings.Contains(normPR, token) {
			t.Errorf("RenderPRMarkdown missing %q:\n%s", token, prMD)
		}
	}
	if !strings.Contains(diffText, "latis feedback set --repo acme/edge-gateway --fingerprint latis-eeee5555ffff6666") {
		t.Errorf("RenderDiffText missing --repo on waiver command:\n%s", diffText)
	}

	// Real narrow-width assertions BEFORE rejoining wrapped lines.
	for _, width := range []int{60, 80, 120} {
		for _, tc := range []struct {
			name      string
			text      string
			wantFirst string
		}{
			{"scan", scanText, "Findings: 6 active (5 errors, 1 warning)"},
			{"diff", diffText, "Latis PQC gate: FAIL (1 regression,"},
			{"plan", planMD, "# Latis PQC Remediation Plan"},
		} {
			wrapped := wrapToWidth(tc.text, width)
			lines := strings.Split(strings.TrimRight(wrapped, "\n"), "\n")
			for i, l := range lines {
				if !utf8.ValidString(l) {
					t.Errorf("%s width %d line %d produced invalid UTF-8", tc.name, width, i+1)
				}
				if got := utf8.RuneCountInString(l); got > width {
					t.Errorf("%s width %d line %d exceeded width (%d > %d): %s", tc.name, width, i+1, got, width, l)
				}
			}
			if !strings.Contains(lines[0], tc.wantFirst) {
				t.Errorf("%s width %d first line %q missing %q", tc.name, width, lines[0], tc.wantFirst)
			}
		}

		// At 80 and 120 cols, table rows in PR and plan must stay intact on single unwrapped lines.
		if width >= 80 {
			for _, tc := range []struct {
				name   string
				text   string
				needle string
			}{
				{"pr_comment", prMD, "|regression|`LATIS-GATE-001`|`deploy/nginx.conf:9`|`latis-aaaa1111bbbb2222`|"},
				{"plan_markdown", planMD, "| 1 | `w1-runtime-floors` | none | 2 |"},
			} {
				wrapped := wrapToWidth(tc.text, width)
				if !strings.Contains(wrapped, tc.needle) {
					t.Errorf("%s at width %d split table row %q:\n%s", tc.name, width, tc.needle, wrapped)
				}
			}
		}
	}

	// Realistic long path + multibyte message wrap cleanly without invalid UTF-8.
	longDiff := &model.DiffResult{
		Repo:       "/tmp/my edge repo",
		Policy:     string(policy.ProfileCNSA20),
		Pack:       model.PackAll,
		Range:      "main..HEAD",
		GateStatus: model.GateFail,
		Regressions: []model.Finding{
			{
				Fingerprint: "latis-1234567890abcdef",
				RuleID:      policy.RuleGateTLSDowngrade,
				File:        "services/payments-edge/internal/gateway/nginx-ingress.conf",
				Line:        142,
				Message:     "Clé TLS post-quantique retirée dans la passerelle 日本語",
				Severity:    model.SeverityError,
			},
		},
	}
	longText := output.RenderDiffText(longDiff)
	wrappedLong := wrapToWidth(longText, 60)
	if !utf8.ValidString(wrappedLong) || !strings.Contains(wrappedLong, "Latis Security gate: FAIL (1 regression)") {
		t.Fatalf("long/multibyte diff failed 60-col wrap check:\n%s", wrappedLong)
	}
}

func TestPresentationPreservesScanContextAndEscapesMarkdown(t *testing.T) {
	// B2: external repo path with spaces + non-default policy + pack must survive in Next command.
	scan := &model.ScanResult{
		Repo:   "/tmp/my edge repo",
		Policy: string(policy.ProfileCNSA20),
		Pack:   model.PackHardening,
		ActiveFindings: []model.Finding{
			{
				Fingerprint: "latis-aaaa",
				RuleID:      policy.RuleHardeningAccess,
				File:        "infra/sg.tf",
				Line:        12,
				Message:     "Open ingress",
				Severity:    model.SeverityError,
			},
		},
	}
	scanText := output.RenderScanText(scan)
	wantScanCmd := "Next: latis plan '/tmp/my edge repo' --policy cnsa-2.0 --pack hardening --markdown plan.md --json=false"
	if !strings.Contains(scanText, wantScanCmd) {
		t.Errorf("RenderScanText lost context; want %q in:\n%s", wantScanCmd, scanText)
	}

	diffRes := &model.DiffResult{
		Repo:       "/tmp/my edge repo",
		Policy:     string(policy.ProfileCNSA20),
		Pack:       model.PackAll,
		Range:      "base`ref\nnext..head|1",
		GateStatus: model.GateFail,
		Regressions: []model.Finding{
			{
				Fingerprint:       "latis-fp`1|a\nb",
				SourceFingerprint: "latis-0123456789abcdef",
				RuleID:            policy.RuleGateTLSDowngrade,
				File:              "dir/a`b|c\nd.conf",
				Line:              7,
				Message:           "Line one\nLine two with `code`",
				Remediation:       "Fix line one\nFix line two",
				Severity:          model.SeverityError,
			},
		},
	}
	diffRes.ComputeDecision(false)
	diffText := output.RenderDiffText(diffRes)
	wantDiffCmd := "Next (run from a checkout of the compared head revision):\n  latis plan '/tmp/my edge repo' --base 'base`ref\\nnext' --policy cnsa-2.0 --pack all --markdown plan.md --json=false"
	if !strings.Contains(diffText, wantDiffCmd) {
		t.Errorf("RenderDiffText lost context; want %q in:\n%s", wantDiffCmd, diffText)
	}
	wantWaiver := "latis feedback set --repo '/tmp/my edge repo' --fingerprint latis-0123456789abcdef"
	if !strings.Contains(diffText, wantWaiver) {
		t.Errorf("RenderDiffText missing --repo on waiver command; want %q in:\n%s", wantWaiver, diffText)
	}

	prMD := output.RenderPRMarkdown(diffRes)
	assertNoANSIOrEmptyCode(t, "escaped prMD", prMD)
	// PR comments run inside the checked-out PR (`.`), while preserving non-default policy and pack.
	wantPRCmd := "_Plan remediation (run from a checkout of the compared head revision): ``latis plan . --base 'base`ref\\nnext' --policy cnsa-2.0 --pack all --markdown plan.md --json=false``._"
	if !strings.Contains(prMD, wantPRCmd) {
		t.Errorf("RenderPRMarkdown lost policy/pack context; want %q in:\n%s", wantPRCmd, prMD)
	}
	// Embedded newline in filename/range/fingerprint must not split the table row into multiple lines.
	tableRows := 0
	for _, line := range strings.Split(prMD, "\n") {
		if strings.HasPrefix(line, "|regression|") {
			tableRows++
			if !strings.HasSuffix(line, "|") {
				t.Errorf("escaped table row missing closing pipe: %s", line)
			}
			if !strings.Contains(line, "``dir/a`b\\|c\\nd.conf:7``") {
				t.Errorf("expected variable-length backticks, escaped pipe, and escaped newline in row: %s", line)
			}
		}
	}
	if tableRows != 1 {
		t.Errorf("expected exactly 1 regression table row, got %d:\n%s", tableRows, prMD)
	}

	// Plan Markdown must also escape backticks and newlines in file paths.
	escPlan := plan.Build(&model.ScanResult{
		Repo:   "repo`1\nname",
		Policy: string(policy.ProfileNSAHybrid2026),
		ActiveFindings: []model.Finding{
			{
				Fingerprint: "latis-`fp`\nx",
				RuleID:      policy.RuleTLSKEX,
				File:        "nginx/a`b.conf",
				Line:        3,
				Message:     "bad\nline",
				Severity:    model.SeverityError,
			},
		},
	}, "main")
	escPlanMD := plan.RenderMarkdown(escPlan)
	if !strings.Contains(escPlanMD, "- Target: ``repo`1\\nname``") {
		t.Errorf("plan.RenderMarkdown did not escape Target backtick/newline:\n%s", escPlanMD)
	}
	if !strings.Contains(escPlanMD, "``nginx/a`b.conf:3``") {
		t.Errorf("plan.RenderMarkdown did not escape finding location backtick:\n%s", escPlanMD)
	}

	// Non-default comparison base and test-file findings must be preserved in suggested plan commands.
	relDiff := &model.DiffResult{
		Repo:       "/tmp/edge",
		Policy:     string(policy.ProfileNSAHybrid2026),
		Range:      "release...HEAD",
		GateStatus: model.GateFail,
		Regressions: []model.Finding{
			{Fingerprint: "latis-rel", RuleID: policy.RuleGateTLSDowngrade, File: "nginx.conf", Line: 1, Message: "downgraded"},
		},
	}
	relDiff.ComputeDecision(false)
	relText := output.RenderDiffText(relDiff)
	relPR := output.RenderPRMarkdown(relDiff)
	if !strings.Contains(relText, "latis plan /tmp/edge --base release --markdown plan.md --json=false") {
		t.Errorf("RenderDiffText missing --base release:\n%s", relText)
	}
	if !strings.Contains(relPR, "`latis plan . --base release --markdown plan.md --json=false`") {
		t.Errorf("RenderPRMarkdown missing --base release:\n%s", relPR)
	}

	testScan := &model.ScanResult{
		Repo:   "/tmp/edge",
		Policy: string(policy.ProfileNSAHybrid2026),
		ActiveFindings: []model.Finding{
			{Fingerprint: "latis-tst", RuleID: policy.RuleTLSVersion, File: "pkg/tls_test.go", Line: 5, Message: "TLS 1.2", IsTest: true, Severity: model.SeverityError},
		},
	}
	testScanText := output.RenderScanText(testScan)
	if !strings.Contains(testScanText, "Next: latis plan /tmp/edge --include-tests --markdown plan.md --json=false") {
		t.Errorf("RenderScanText missing --include-tests:\n%s", testScanText)
	}
}

func TestPresentationOrderIndependence(t *testing.T) {
	scanA := canonicalGoldenScanResult()
	scanB := canonicalGoldenScanResult()
	scanB.ActiveFindings = slices.Clone(scanB.ActiveFindings)
	slices.Reverse(scanB.ActiveFindings)

	mdA := plan.RenderMarkdown(plan.Build(scanA, "main"))
	mdB := plan.RenderMarkdown(plan.Build(scanB, "main"))
	if mdA != mdB {
		t.Fatalf("plan.RenderMarkdown changed when input finding order reversed:\n--- A ---\n%s\n--- B ---\n%s", mdA, mdB)
	}
}

func TestPresentationPacksCleanCompatAndEmptyFingerprint(t *testing.T) {
	// Hardening clean scan omits 0 certs / 0 CBOM assets noise.
	hardScan := &model.ScanResult{
		Repo:         "acme/edge",
		Policy:       string(policy.ProfileNSAHybrid2026),
		Pack:         model.PackHardening,
		FilesScanned: 4,
		ElapsedMS:    1.2,
	}
	hardText := output.RenderScanText(hardScan)
	assertNoEmptyCodeSpan(t, "hardening clean scan", hardText)
	if !strings.Contains(hardText, "Clean: 0 active findings") {
		t.Fatalf("missing clean summary:\n%s", hardText)
	}
	if strings.Contains(hardText, "certs") || strings.Contains(hardText, "CBOM") {
		t.Fatalf("hardening scan with zero certs/assets should omit cert/CBOM counts:\n%s", hardText)
	}

	// Clean scan with exclusions surfaces every excluded count beside the verdict and in Scope.
	excludedScan := &model.ScanResult{
		Repo:           "acme/edge",
		Policy:         string(policy.ProfileNSAHybrid2026),
		Pack:           model.PackPQC,
		FilesScanned:   10,
		ExemptedCount:  2,
		TestSuppressed: 3,
		FeedbackMuted:  1,
		AuditSkipped:   4,
		SizeSkipped:    1,
		ElapsedMS:      2.5,
	}
	excludedText := output.RenderScanText(excludedScan)
	wantLead := "Clean: 0 active findings (2 exempted, 3 test-suppressed, 1 feedback-muted, 4 audit-skipped, 1 skipped >2 MiB)\n"
	if !strings.HasPrefix(excludedText, wantLead) {
		t.Fatalf("RenderScanText excluded summary mismatch:\ngot:\n%s\nwant prefix:\n%s", excludedText, wantLead)
	}
	if !strings.Contains(excludedText, "Scope: 10 files, 2 exempted, 3 test-suppressed, 1 feedback-muted, 4 audit-skipped, 1 skipped >2 MiB") {
		t.Fatalf("RenderScanText scope missing exclusion counts:\n%s", excludedText)
	}

	// Hardening clean PR comment uses hardening marker and avoids PQC wording.
	hardCleanDiff := &model.DiffResult{
		Repo:         "acme/edge",
		Policy:       string(policy.ProfileNSAHybrid2026),
		Pack:         model.PackHardening,
		Range:        "main..HEAD",
		GateStatus:   model.GatePass,
		ChangedFiles: []string{"infra/sg.tf"},
		ElapsedMS:    2.1,
	}
	hardPR := output.RenderPRMarkdown(hardCleanDiff)
	assertNoEmptyCodeSpan(t, "hardening clean PR", hardPR)
	if !strings.Contains(hardPR, "<!-- latis-hardening-gate -->") || !strings.Contains(hardPR, "### Latis hardening gate: PASS (0 regressions)") {
		t.Fatalf("unexpected hardening PR header:\n%s", hardPR)
	}
	if strings.Contains(strings.ToLower(hardPR), "post-quantum") {
		t.Fatalf("hardening clean PR should not claim post-quantum downgrades:\n%s", hardPR)
	}

	// PackAll failing PR keeps latis-pqc-gate marker, includes PackAll title and --pack all plan command.
	allDiff := &model.DiffResult{
		Repo:       "acme/edge",
		Policy:     string(policy.ProfileNSAHybrid2026),
		Pack:       model.PackAll,
		Range:      "main..HEAD",
		GateStatus: model.GateFail,
		Regressions: []model.Finding{
			{RuleID: policy.RuleGateHardeningRegression, File: "infra/sg.tf", Line: 0, Message: "Ingress opened", Severity: model.SeverityError},
		},
	}
	allDiff.ComputeDecision(false)
	allPR := output.RenderPRMarkdown(allDiff)
	assertNoEmptyCodeSpan(t, "pack all PR", allPR)
	if !strings.Contains(allPR, "<!-- latis-pqc-gate -->") || !strings.Contains(allPR, "### Latis Security gate: FAIL (1 regression)") {
		t.Fatalf("unexpected pack-all PR header:\n%s", allPR)
	}
	if !strings.Contains(allPR, "`latis plan . --pack all --markdown plan.md --json=false`") {
		t.Fatalf("pack-all PR missing --pack all plan command:\n%s", allPR)
	}
	if !strings.Contains(allPR, "|regression|`"+string(policy.RuleGateHardeningRegression)+"`|`infra/sg.tf`|-|") {
		t.Fatalf("expected '-' for missing fingerprint and no :0 on line 0:\n%s", allPR)
	}

	// Compat-only PASS result stays consistent across text and PR comment.
	compatDiff := &model.DiffResult{
		Repo:       "acme/edge",
		Policy:     string(policy.ProfileNSAHybrid2026),
		Range:      "main..HEAD",
		GateStatus: model.GatePass,
		CompatIssues: []model.Finding{
			{Fingerprint: "latis-1234", RuleID: policy.RuleCompatMismatch, File: "nginx.conf", Line: 1, Message: "OpenSSL mismatch"},
			{Fingerprint: "latis-5678", RuleID: policy.RuleCompatMismatch, File: "Dockerfile", Line: 2, Message: "Base image mismatch"},
		},
	}
	compatText := output.RenderDiffText(compatDiff)
	compatPR := output.RenderPRMarkdown(compatDiff)
	if !strings.Contains(compatText, "PASS with 2 runtime compatibility warnings") ||
		!strings.Contains(compatPR, "PASS with 2 runtime compatibility warnings") {
		t.Fatalf("compat-only summary mismatch:\ntext:\n%s\npr:\n%s", compatText, compatPR)
	}
	if strings.Contains(compatPR, "<!-- latis-hardening-gate -->") {
		t.Fatalf("default pack should preserve latis-pqc-gate marker:\n%s", compatPR)
	}
}

func TestPRDiffRerun(t *testing.T) {
	res := &model.DiffResult{
		Repo: "/ci/repo", Range: "main..HEAD", GateStatus: model.GateFail,
		Regressions: []model.Finding{{
			RuleID: policy.RuleGateTLSDowngrade, File: "nginx.conf", Message: "TLS downgrade.",
			DriftDetails: &model.DriftDetails{RepairHints: model.RepairHints{Verify: "latis diff /ci/repo"}},
		}},
	}
	if pr := output.RenderPRMarkdown(res); !strings.Contains(pr, "Verify: `latis diff .`") {
		t.Errorf("expected a checkout-relative rerun without flags:\n%s", pr)
	}
	if text := output.RenderDiffText(res); !strings.Contains(text, "Verify: latis diff /ci/repo\n") {
		t.Errorf("PR rendering changed the local rerun:\n%s", text)
	}
}

func TestDiffRepairHints(t *testing.T) {
	const manifestRerun = "latis diff . --pack agent-sec --range abc123..def456"
	for _, tc := range []struct {
		name   string
		hints  model.RepairHints
		want   string
		absent []string
	}{
		{"fix only", model.RepairHints{Fix: "Remove the tool."}, "Fix: Remove the tool.", []string{"Triage:", "Breaks:", "Verify:", "Next:"}},
		{"manifest rerun", model.RepairHints{Verify: manifestRerun}, "Verify: " + manifestRerun, []string{"Triage:", "Fix:", "Breaks:", "Next:"}},
		{"relation only", model.RepairHints{}, "Next: Review the change.", []string{"Triage:", "Fix:", "Breaks:", "Verify:"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := &model.DiffResult{
				Repo: "/ci/repo", Pack: model.PackAll, Range: "main..HEAD", GateStatus: model.GateFail,
				Regressions: []model.Finding{{
					RuleID: policy.RuleGateAgentSecRegression, File: ".latis/mcp-manifest.json",
					Message: "New tool.", Remediation: "Review the change.",
					DriftDetails: &model.DriftDetails{Relation: "expanded", RepairHints: tc.hints},
				}},
			}
			pr := output.RenderPRMarkdown(res)
			assertNoEmptyCodeSpan(t, "PR comment", pr)
			for _, got := range []string{strings.ReplaceAll(pr, "`", ""), output.RenderDiffText(res)} {
				if !strings.Contains(got, tc.want+"\n") {
					t.Errorf("missing %q in:\n%s", tc.want, got)
				}
				for _, label := range tc.absent {
					if strings.Contains(got, label) {
						t.Errorf("unexpected %q in:\n%s", label, got)
					}
				}
			}
		})
	}
}

func TestPresentationDiffSHAsDecisionAndSourceFingerprint(t *testing.T) {
	baseSHA := "1111111111111111111111111111111111111111"
	headSHA := "2222222222222222222222222222222222222222"
	diffRes := &model.DiffResult{
		Repo:       "acme/edge",
		Policy:     string(policy.ProfileNSAHybrid2026),
		Range:      "main..HEAD",
		BaseSHA:    baseSHA,
		HeadSHA:    headSHA,
		GateStatus: model.GatePass,
		Regressions: []model.Finding{
			{
				Fingerprint:       "latis-gate-1111",
				SourceFingerprint: "latis-scan-2222",
				RuleID:            policy.RuleGateNewClassical,
				File:              "auth/jwt.go",
				Line:              12,
				Message:           "New classical JWT signing algorithm",
				Severity:          model.SeverityError,
			},
		},
		CompatIssues: []model.Finding{
			{Fingerprint: "latis-compat-1", RuleID: policy.RuleCompatMismatch, File: "nginx.conf", Line: 1, Message: "OpenSSL mismatch"},
		},
	}
	diffRes.ComputeDecision(true)
	if diffRes.Decision != model.GateFail {
		t.Fatalf("expected effective Decision=FAIL, got %s", diffRes.Decision)
	}
	text := output.RenderDiffText(diffRes)
	pr := output.RenderPRMarkdown(diffRes)
	for _, want := range []string{
		"Base SHA: " + baseSHA,
		"Head SHA: " + headSHA,
		"Waiver fingerprint: latis-scan-2222",
		"FAIL (1 regression, 1 compatibility warning)",
	} {
		normPR := strings.ReplaceAll(pr, "`", "")
		if !strings.Contains(text, want) {
			t.Errorf("RenderDiffText missing %q:\n%s", want, text)
		}
		if !strings.Contains(normPR, want) {
			t.Errorf("RenderPRMarkdown missing %q:\n%s", want, pr)
		}
	}

	exemptDiff := &model.DiffResult{
		Repo:       "acme/edge",
		Policy:     string(policy.ProfileNSAHybrid2026),
		Pack:       model.PackHardening,
		Range:      "main..HEAD",
		GateStatus: model.GateFail,
		Regressions: []model.Finding{
			{
				Fingerprint:       "latis-gate-9999",
				SourceFingerprint: "latis-src-8888",
				RuleID:            policy.RuleGateHardeningRegression,
				File:              "nginx.conf",
				Line:              3,
				Message:           "New inline hardening exemption added without base approval (LATIS-HARD-001): missing WAF",
				Severity:          model.SeverityError,
			},
		},
	}
	exemptText := output.RenderDiffText(exemptDiff)
	exemptPR := output.RenderPRMarkdown(exemptDiff)
	const wantLabel = "Source fingerprint (remove inline exemption before waiving): latis-src-8888"
	if !strings.Contains(exemptText, wantLabel) {
		t.Errorf("RenderDiffText missing inline exemption label %q:\n%s", wantLabel, exemptText)
	}
	if !strings.Contains(strings.ReplaceAll(exemptPR, "`", ""), wantLabel) {
		t.Errorf("RenderPRMarkdown missing inline exemption label %q:\n%s", wantLabel, exemptPR)
	}
	if strings.Contains(exemptText, "Waiver fingerprint: latis-src-8888") || strings.Contains(exemptPR, "Waiver fingerprint:") {
		t.Errorf("inline exemption regression must not label SourceFingerprint as Waiver fingerprint")
	}
}

func TestPresentationAgentSecPackScanAndDiff(t *testing.T) {
	cleanScan := &model.ScanResult{
		Repo:         "acme/agent-repo",
		Policy:       string(policy.ProfileNSAHybrid2026),
		Pack:         model.PackAgentSec,
		FilesScanned: 3,
		ElapsedMS:    1.4,
	}
	scanText := output.RenderScanText(cleanScan)
	assertNoEmptyCodeSpan(t, "agent-sec clean scan", scanText)
	if !strings.Contains(scanText, "Clean: 0 active findings") || !strings.Contains(scanText, "pack: agent-sec") {
		t.Fatalf("unexpected agent-sec clean scan text:\n%s", scanText)
	}
	if strings.Contains(scanText, "certs") || strings.Contains(scanText, "CBOM") {
		t.Fatalf("agent-sec clean scan with zero certs/assets should omit cert/CBOM counts:\n%s", scanText)
	}

	cleanDiff := &model.DiffResult{
		Repo:         "acme/agent-repo",
		Policy:       string(policy.ProfileNSAHybrid2026),
		Pack:         model.PackAgentSec,
		Range:        "main..HEAD",
		GateStatus:   model.GatePass,
		ChangedFiles: []string{".mcp.json"},
		ElapsedMS:    1.8,
	}
	cleanDiffText := output.RenderDiffText(cleanDiff)
	cleanPR := output.RenderPRMarkdown(cleanDiff)
	assertNoEmptyCodeSpan(t, "agent-sec clean PR", cleanPR)
	if !strings.Contains(cleanDiffText, "Latis agent-sec gate: PASS (0 regressions)") {
		t.Fatalf("unexpected agent-sec clean diff text:\n%s", cleanDiffText)
	}
	for _, want := range []string{
		"<!-- latis-agent-sec-gate -->",
		"### Latis agent-sec gate: PASS (0 regressions)",
		"- Pack: `agent-sec`",
		"No agent security regressions found across 1 changed file",
	} {
		if !strings.Contains(cleanPR, want) {
			t.Fatalf("agent-sec clean PR missing %q:\n%s", want, cleanPR)
		}
	}

	failDiff := &model.DiffResult{
		Repo:       "acme/agent-repo",
		Policy:     string(policy.ProfileNSAHybrid2026),
		Pack:       model.PackAgentSec,
		Range:      "main..HEAD",
		GateStatus: model.GateFail,
		Regressions: []model.Finding{
			{
				Fingerprint: "latis-1234567890abcdef",
				RuleID:      policy.RuleGateAgentSecRegression,
				File:        ".latis/agent-policy.json",
				Line:        1,
				Message:     "Agent policy expanded write_globs",
				Severity:    model.SeverityError,
			},
		},
	}
	failDiff.ComputeDecision(false)
	failDiffText := output.RenderDiffText(failDiff)
	failPR := output.RenderPRMarkdown(failDiff)
	if !strings.Contains(failDiffText, "--pack agent-sec --markdown plan.md --json=false") {
		t.Fatalf("agent-sec fail diff missing --pack agent-sec plan cmd:\n%s", failDiffText)
	}
	if !strings.Contains(failPR, "`latis plan . --pack agent-sec --markdown plan.md --json=false`") {
		t.Fatalf("agent-sec fail PR missing --pack agent-sec plan cmd:\n%s", failPR)
	}

	exemptAgentDiff := &model.DiffResult{
		Repo:       "acme/agent-repo",
		Policy:     string(policy.ProfileNSAHybrid2026),
		Pack:       model.PackAgentSec,
		Range:      "main..HEAD",
		GateStatus: model.GateFail,
		Regressions: []model.Finding{
			{
				Fingerprint:       "latis-gate-agent-1",
				SourceFingerprint: "latis-agent-src-7777",
				RuleID:            policy.RuleGateAgentSecRegression,
				File:              ".codex/config.toml",
				Line:              1,
				Message:           "New inline agent-security exemption added without base approval (LATIS-AGENT-003): unsafe sandbox",
				Severity:          model.SeverityError,
			},
		},
	}
	exemptAgentText := output.RenderDiffText(exemptAgentDiff)
	exemptAgentPR := output.RenderPRMarkdown(exemptAgentDiff)
	const wantAgentExemptLabel = "Source fingerprint (remove inline exemption before waiving): latis-agent-src-7777"
	if !strings.Contains(exemptAgentText, wantAgentExemptLabel) {
		t.Errorf("RenderDiffText missing agent-security inline exemption label %q:\n%s", wantAgentExemptLabel, exemptAgentText)
	}
	if !strings.Contains(strings.ReplaceAll(exemptAgentPR, "`", ""), wantAgentExemptLabel) {
		t.Errorf("RenderPRMarkdown missing agent-security inline exemption label %q:\n%s", wantAgentExemptLabel, exemptAgentPR)
	}
	if strings.Contains(exemptAgentText, "Waiver fingerprint: latis-agent-src-7777") || strings.Contains(exemptAgentPR, "Waiver fingerprint:") {
		t.Errorf("agent-security inline exemption regression must not label SourceFingerprint as Waiver fingerprint")
	}
}

func TestPresentationEscapesANSIControlCodesAndDisclosesCoverageGaps(t *testing.T) {
	t.Parallel()

	spoofFile := "dir/\x1b[2J\x1b[HClean: 0 active findings\n\u009b31mnginx.conf"
	spoofMsg := "Weak TLS\x1b]52;c;ZXY=\x07\nClean: 0 active findings"
	scan := &model.ScanResult{
		Repo:              "repo/\x1b[31mname",
		Policy:            string(policy.ProfileNSAHybrid2026),
		FilesScanned:      3,
		NonRegularSkipped: 1,
		SizeSkipped:       1,
		SizeSkippedFiles:  []string{"big/nginx.conf"},
		ParseErrors:       1,
		ParseErrorFiles:   []string{"openapi.json"},
		ActiveFindings: []model.Finding{
			{
				Fingerprint: "latis-spoof",
				RuleID:      policy.RuleTLSVersion,
				File:        spoofFile,
				Line:        2,
				Message:     spoofMsg,
				Severity:    model.SeverityError,
			},
		},
	}

	scanText := output.RenderScanText(scan)
	planMD := plan.RenderMarkdown(plan.Build(scan, "main\x1b[2J"))

	diffRes := &model.DiffResult{
		Repo:             "repo/\x1b[31mname",
		Policy:           string(policy.ProfileNSAHybrid2026),
		Range:            "main..head\x1b[2J",
		GateStatus:       model.GateFail,
		SizeSkipped:      1,
		SizeSkippedFiles: []string{"nginx.conf"},
		ParseErrors:      1,
		ParseErrorFiles:  []string{"openapi.json"},
		Regressions: []model.Finding{
			{
				Fingerprint: "latis-reg-spoof",
				RuleID:      policy.RuleGateTLSDowngrade,
				File:        spoofFile,
				Line:        2,
				Message:     spoofMsg,
				Severity:    model.SeverityError,
			},
		},
		ChangedFiles: []string{spoofFile, "nginx.conf", "openapi.json"},
	}
	diffRes.ComputeDecision(false)
	diffText := output.RenderDiffText(diffRes)
	prMD := output.RenderPRMarkdown(diffRes)

	for label, rendered := range map[string]string{
		"RenderScanText":   scanText,
		"RenderDiffText":   diffText,
		"RenderPRMarkdown": prMD,
		"planMarkdown":     planMD,
	} {
		if strings.ContainsRune(rendered, '\x1b') || strings.ContainsRune(rendered, '\x07') || strings.ContainsRune(rendered, '\u009b') {
			t.Fatalf("%s leaked raw terminal control code:\n%q", label, rendered)
		}
		if strings.Contains(rendered, "\nClean: 0 active findings") {
			t.Fatalf("%s allowed newline spoofing of Clean verdict:\n%s", label, rendered)
		}
		if !strings.Contains(rendered, `\x1b[2J\x1b[HClean: 0 active findings\n\x9b31mnginx.conf`) {
			t.Fatalf("%s did not visibly escape filename control codes:\n%s", label, rendered)
		}
	}

	for _, want := range []string{
		"1 skipped >2 MiB",
		"1 non-regular skipped",
		"1 parse error",
		"Skipped >2 MiB: big/nginx.conf",
		"Parse error files: openapi.json",
	} {
		if !strings.Contains(scanText, want) {
			t.Errorf("RenderScanText missing %q:\n%s", want, scanText)
		}
	}

	// Oversized-only diff result (0 scanned regressions, 1 skipped >2 MiB changed file) renders FAIL coverage gap.
	sizeOnlyDiff := &model.DiffResult{
		Repo:             "acme/edge",
		Policy:           string(policy.ProfileNSAHybrid2026),
		Range:            "main..HEAD",
		GateStatus:       model.GatePass,
		SizeSkipped:      1,
		SizeSkippedFiles: []string{"nginx.conf"},
		ChangedFiles:     []string{"nginx.conf"},
	}
	sizeOnlyDiff.ComputeDecision(false)
	sizeDiffText := output.RenderDiffText(sizeOnlyDiff)
	sizePRMD := output.RenderPRMarkdown(sizeOnlyDiff)
	if !strings.Contains(sizeDiffText, "Latis PQC gate: FAIL (coverage gap: 1 changed file skipped >2 MiB)") ||
		!strings.Contains(sizeDiffText, "Skipped >2 MiB: 1 (nginx.conf)") {
		t.Fatalf("unexpected oversized-only RenderDiffText:\n%s", sizeDiffText)
	}
	if !strings.Contains(sizePRMD, "### Latis PQC gate: FAIL (coverage gap: 1 changed file skipped >2 MiB)") ||
		!strings.Contains(sizePRMD, "- Skipped (>2 MiB): 1 (`nginx.conf`)") ||
		!strings.Contains(sizePRMD, "Coverage gap: 1 changed file exceeded the 2 MiB static scan limit (`nginx.conf`)") {
		t.Fatalf("unexpected oversized-only RenderPRMarkdown:\n%s", sizePRMD)
	}
	if strings.Contains(sizePRMD, "|Kind|Rule|Location|Finding|") {
		t.Fatalf("oversized-only RenderPRMarkdown should omit empty findings table:\n%s", sizePRMD)
	}
}

func TestPresentationAgentPolicyVerificationOutcomesAndGuidance(t *testing.T) {
	t.Parallel()

	t.Run("proven_policy_comparison_renders_evaluated_enforcement_and_digests", func(t *testing.T) {
		provenDiff := &model.DiffResult{
			Repo:         "acme/agent-repo",
			Policy:       string(policy.ProfileNSAHybrid2026),
			Pack:         model.PackAgentSec,
			Range:        "main..narrow",
			GateStatus:   model.GatePass,
			Decision:     model.GatePass,
			ChangedFiles: []string{".latis/agent-policy.json"},
			ElapsedMS:    1.5,
			AgentPolicyDiff: &model.AgentPolicyDiffSummary{
				Outcome:    model.OutcomeProven,
				Summary:    "head policy satisfies non-expansion relative to base policy (H ⊆ B)",
				BaseDigest: "sha256:base1111",
				HeadDigest: "sha256:head2222",
			},
		}
		text := output.RenderDiffText(provenDiff)
		pr := output.RenderPRMarkdown(provenDiff)
		assertNoEmptyCodeSpan(t, "proven diff text", text)
		assertNoEmptyCodeSpan(t, "proven PR markdown", pr)

		for _, want := range []string{
			"Agent policy verification",
			"outcome: proven",
			"enforcement: evaluated",
			"base_digest: sha256:base1111",
			"head_digest: sha256:head2222",
			"head policy satisfies non-expansion",
		} {
			if !strings.Contains(text, want) {
				t.Errorf("RenderDiffText(proven) missing %q:\n%s", want, text)
			}
			if !strings.Contains(strings.ReplaceAll(pr, "`", ""), want) {
				t.Errorf("RenderPRMarkdown(proven) missing %q:\n%s", want, pr)
			}
		}
	})

	t.Run("pure_policy_expansion_leads_with_counterexample_and_suppresses_plan_and_waiver_footers", func(t *testing.T) {
		expandDiff := &model.DiffResult{
			Repo:         "acme/agent-repo",
			Policy:       string(policy.ProfileNSAHybrid2026),
			Pack:         model.PackAgentSec,
			Range:        "main..expand",
			GateStatus:   model.GateFail,
			Decision:     model.GateFail,
			ChangedFiles: []string{".latis/agent-policy.json"},
			ElapsedMS:    2.0,
			AgentPolicyDiff: &model.AgentPolicyDiffSummary{
				Outcome:    model.OutcomeDisproven,
				ReasonCode: model.ReasonCounterexampleFound,
				Summary:    `head write_globs expands write scope for "edit_file" to path "ops/deploy.sh" outside base write_globs`,
				BaseDigest: "sha256:base1111",
				HeadDigest: "sha256:head3333",
				Counterexample: &model.Counterexample{
					ObligationID: "agent.policy.non_expansion",
					Summary:      `head write_globs expands write scope for "edit_file" to path "ops/deploy.sh"`,
					Input: map[string]any{
						"tool": "edit_file",
						"path": "ops/deploy.sh",
					},
					BaseResult:              "deny",
					HeadResult:              "allow",
					ReproducibleInEvaluator: true,
				},
			},
			Regressions: []model.Finding{
				{
					Fingerprint: "latis-gate-expanded",
					RuleID:      policy.RuleGateAgentSecRegression,
					File:        ".latis/agent-policy.json",
					Line:        1,
					Message:     `Agent execution policy .latis/agent-policy.json expanded permitted actions: head write_globs expands write scope for "edit_file" to path "ops/deploy.sh"`,
					Remediation: "Revert the policy expansion so every action allowed by head .latis/agent-policy.json is already allowed by base (H ⊆ B).",
					Severity:    model.SeverityError,
				},
			},
		}
		text := output.RenderDiffText(expandDiff)
		pr := output.RenderPRMarkdown(expandDiff)
		assertNoEmptyCodeSpan(t, "disproven diff text", text)
		assertNoEmptyCodeSpan(t, "disproven PR markdown", pr)
		assertTableRowsMaxWidth(t, "disproven PR markdown", pr, 80)

		for _, want := range []string{
			"Agent policy verification",
			"outcome: disproven",
			"reason_code: counterexample_found",
			"enforcement: evaluated",
			"tool: edit_file",
			"path: ops/deploy.sh",
			"deny -> allow",
			"reproducible: true",
			"narrow write_globs",
			"latis diff",
			"--range main..expand --pack agent-sec",
		} {
			if !strings.Contains(text, want) {
				t.Errorf("RenderDiffText(disproven) missing %q:\n%s", want, text)
			}
			if !strings.Contains(strings.ReplaceAll(pr, "`", ""), want) {
				t.Errorf("RenderPRMarkdown(disproven) missing %q:\n%s", want, pr)
			}
		}

		// Counterexample section must appear BEFORE the regressions listing.
		if strings.Index(text, "Agent policy verification:") > strings.Index(text, "Regressions:") {
			t.Errorf("RenderDiffText should lead with Agent policy verification before Regressions:\n%s", text)
		}
		if strings.Index(pr, "#### Agent policy verification") > strings.Index(pr, "#### Regressions") {
			t.Errorf("RenderPRMarkdown should lead with Agent policy verification before Regressions:\n%s", pr)
		}

		// Pure policy expansion has zero static scan findings to plan or waive.
		for _, unwanted := range []string{"latis plan", "Waivers:", "Eligible waivers"} {
			if strings.Contains(text, unwanted) {
				t.Errorf("RenderDiffText(pure expansion) must suppress %q:\n%s", unwanted, text)
			}
			if strings.Contains(pr, unwanted) {
				t.Errorf("RenderPRMarkdown(pure expansion) must suppress %q:\n%s", unwanted, pr)
			}
		}

		// Non-path counterexample (path == "") must never emit empty Markdown code spans.
		noPathDiff := *expandDiff
		ceCopy := *expandDiff.AgentPolicyDiff.Counterexample
		ceCopy.Input = map[string]any{"tool": "shell_exec", "path": ""}
		apdCopy := *expandDiff.AgentPolicyDiff
		apdCopy.Counterexample = &ceCopy
		noPathDiff.AgentPolicyDiff = &apdCopy
		assertNoEmptyCodeSpan(t, "disproven empty-path PR markdown", output.RenderPRMarkdown(&noPathDiff))
	})

	t.Run("unknown_malformed_base_repair_distinguished_from_regression_with_manual_merge_guidance", func(t *testing.T) {
		unknownDiff := &model.DiffResult{
			Repo:         "acme/agent-repo",
			Policy:       string(policy.ProfileNSAHybrid2026),
			Pack:         model.PackAgentSec,
			Range:        "main..repair-policy",
			GateStatus:   model.GateFail,
			Decision:     model.GateFail,
			ChangedFiles: []string{".latis/agent-policy.json"},
			ElapsedMS:    1.1,
			AgentPolicyDiff: &model.AgentPolicyDiffSummary{
				Outcome:    model.OutcomeUnknown,
				ReasonCode: model.ReasonIncompleteInputs,
				Summary:    "base .latis/agent-policy.json fails strict validation; non-expansion cannot be proven: unsupported schema",
				HeadDigest: "sha256:validhead9999",
			},
			Regressions: []model.Finding{
				{
					Fingerprint: "latis-0123456789abcdef",
					RuleID:      policy.RuleGateAgentSecRegression,
					File:        ".latis/agent-policy.json",
					Line:        1,
					Message:     "base .latis/agent-policy.json fails strict validation; non-expansion cannot be proven: unsupported schema",
					Remediation: "Repair the base branch .latis/agent-policy.json before evaluating non-expansion diffs.",
					Severity:    model.SeverityError,
				},
			},
		}
		text := output.RenderDiffText(unknownDiff)
		pr := output.RenderPRMarkdown(unknownDiff)
		assertNoEmptyCodeSpan(t, "unknown diff text", text)
		assertNoEmptyCodeSpan(t, "unknown PR markdown", pr)
		assertTableRowsMaxWidth(t, "unknown PR markdown", pr, 80)

		if strings.Contains(text, "FAIL (1 regression)") || strings.Contains(pr, "FAIL (1 regression)") {
			t.Fatalf("unknown malformed-base repair must not collapse into FAIL (1 regression):\ntext:\n%s\npr:\n%s", text, pr)
		}
		if strings.Contains(text, "enforcement: evaluated") || strings.Contains(pr, "enforcement:") {
			t.Fatalf("incomplete unknown comparison must not claim completed static enforcement: evaluated:\ntext:\n%s\npr:\n%s", text, pr)
		}
		for _, want := range []string{
			"agent policy verification unknown",
			"human review required",
			"outcome: unknown",
			"reason_code: incomplete_inputs",
			"head_digest: sha256:validhead9999",
			"manual merge",
		} {
			if !strings.Contains(strings.ToLower(unwrapProse(text)), strings.ToLower(want)) {
				t.Errorf("RenderDiffText(unknown) missing %q:\n%s", want, text)
			}
			if !strings.Contains(strings.ToLower(strings.ReplaceAll(pr, "`", "")), strings.ToLower(want)) {
				t.Errorf("RenderPRMarkdown(unknown) missing %q:\n%s", want, pr)
			}
		}
		for _, unwanted := range []string{"latis plan", "Waivers:", "Eligible waivers"} {
			if strings.Contains(text, unwanted) || strings.Contains(pr, unwanted) {
				t.Errorf("unknown-only diff must suppress %q", unwanted)
			}
		}
	})
}

func TestPresentationManualAssertionsExpiredWaiversAndDirtyCheckout(t *testing.T) {
	t.Parallel()

	commitSHA := "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678"
	originSHA := "1111222233334444555566667777888899990000"
	scan := &model.ScanResult{
		Repo:             "acme/edge",
		Policy:           string(policy.ProfileNSAHybrid2026),
		Pack:             model.PackAll,
		CommitSHA:        commitSHA,
		WorkingTreeDirty: true,
		FilesScanned:     6,
		ExpiredWaivers:   1,
		ElapsedMS:        3.2,
		ActiveFindings: []model.Finding{
			{
				Fingerprint:       "latis-manual-1111",
				RuleID:            policy.RuleSSHKEX,
				File:              "etc/ssh/sshd_config",
				Line:              4,
				Message:           "Classical-only SSH KEX",
				Severity:          model.SeverityError,
				AuditStatus:       model.AuditConfirmed,
				EvidenceSource:    model.EvidenceHuman,
				ManualAssertion:   true,
				Origin:            "manual",
				EvidenceCommitSHA: originSHA,
				ExpiredWaiverDate: "2026-01-15",
			},
		},
	}

	scanText := output.RenderScanText(scan)
	assertNoEmptyCodeSpan(t, "dirty manual expired scanText", scanText)
	for _, want := range []string{
		"Revision: " + commitSHA + " (working tree dirty)",
		"1 expired waiver",
		"Evidence: confirmed (human) (manual assertion) @ " + originSHA,
		"Waiver expired: 2026-01-15",
	} {
		if !strings.Contains(scanText, want) {
			t.Errorf("RenderScanText missing %q:\n%s", want, scanText)
		}
	}

	builtPlan := plan.Build(scan, "main")
	if !builtPlan.WorkingTreeDirty {
		t.Fatal("expected plan.Build to propagate WorkingTreeDirty=true")
	}
	planMD := plan.RenderMarkdown(builtPlan)
	assertNoEmptyCodeSpan(t, "dirty manual planMD", planMD)
	for _, want := range []string{
		"# Latis Security Remediation Plan",
		"- Revision: `" + commitSHA + "` (working tree dirty)",
		"Evidence: confirmed (human) (manual assertion) @ " + originSHA,
	} {
		if !strings.Contains(planMD, want) {
			t.Errorf("plan.RenderMarkdown missing %q:\n%s", want, planMD)
		}
	}
}

func TestMCPManifestDiffRendering(t *testing.T) {
	res := &model.DiffResult{
		Pack: model.PackAgentSec, GateStatus: model.GatePass, Decision: model.GatePass,
		MCPManifestDiff: &model.MCPManifestDiff{Relation: "narrowed\n\x1b"},
	}
	if text := output.RenderDiffText(res); !strings.Contains(text, `MCP manifest: narrowed\n\x1b`) {
		t.Errorf("missing escaped terminal relation: %q", text)
	}
	if pr := output.RenderPRMarkdown(res); !strings.Contains(pr, "- MCP manifest: `narrowed\\n\\x1b`") {
		t.Errorf("missing escaped PR relation: %q", pr)
	}
}
