package model_test

import (
	"strings"
	"testing"

	"github.com/mattpjohnston/latis/internal/model"
)

func TestEnumIsValid(t *testing.T) {
	t.Parallel()

	t.Run("TriageKind", func(t *testing.T) {
		for _, kind := range []model.TriageKind{"reachable_violation", "inductive_strengthening_needed", "spec_weakened", "model_changed", "solver_unknown"} {
			if !kind.IsValid() {
				t.Errorf("invalid triage %q", kind)
			}
		}
		if model.TriageKind("").IsValid() || model.TriageKind("unknown").IsValid() {
			t.Error("unexpected triage accepted")
		}
	})

	t.Run("GateStatus", func(t *testing.T) {
		t.Parallel()
		for _, v := range []model.GateStatus{model.GatePass, model.GateFail} {
			if !v.IsValid() {
				t.Errorf("GateStatus(%q).IsValid() = false, want true", v)
			}
		}
		for _, v := range []model.GateStatus{"", "pass", "fail", "UNKNOWN"} {
			if v.IsValid() {
				t.Errorf("GateStatus(%q).IsValid() = true, want false", v)
			}
		}
	})

	t.Run("FeedbackStatus", func(t *testing.T) {
		t.Parallel()
		for _, v := range []model.FeedbackStatus{
			model.FeedbackUseful,
			model.FeedbackFalsePos,
			model.FeedbackUnimportant,
		} {
			if !v.IsValid() {
				t.Errorf("FeedbackStatus(%q).IsValid() = false, want true", v)
			}
		}
		for _, v := range []model.FeedbackStatus{"", "USEFUL", "ignored", "false-positive"} {
			if v.IsValid() {
				t.Errorf("FeedbackStatus(%q).IsValid() = true, want false", v)
			}
		}
	})

	t.Run("AuditStatus", func(t *testing.T) {
		t.Parallel()
		for _, v := range []model.AuditStatus{
			model.AuditConfirmed,
			model.AuditNeedsValidation,
			model.AuditRejected,
		} {
			if !v.IsValid() {
				t.Errorf("AuditStatus(%q).IsValid() = false, want true", v)
			}
		}
		for _, v := range []model.AuditStatus{"", "CONFIRMED", "pending", "waived"} {
			if v.IsValid() {
				t.Errorf("AuditStatus(%q).IsValid() = true, want false", v)
			}
		}
	})

	t.Run("EvidenceSource", func(t *testing.T) {
		t.Parallel()
		for _, v := range []model.EvidenceSource{
			model.EvidenceStatic,
			model.EvidenceWire,
			model.EvidenceRuntime,
			model.EvidenceChallenger,
			model.EvidenceHuman,
		} {
			if !v.IsValid() {
				t.Errorf("EvidenceSource(%q).IsValid() = false, want true", v)
			}
		}
		for _, v := range []model.EvidenceSource{"", "WIRE", "manual", "agent"} {
			if v.IsValid() {
				t.Errorf("EvidenceSource(%q).IsValid() = true, want false", v)
			}
		}
	})

	t.Run("Posture", func(t *testing.T) {
		t.Parallel()
		cryptoPostures := []model.Posture{
			model.PosturePQCReady,
			model.PostureStopgap,
			model.PostureQuantumSafe,
			model.PostureQuantumVulnerable,
		}
		for _, v := range cryptoPostures {
			if !v.IsValid() {
				t.Errorf("Posture(%q).IsValid() = false, want true", v)
			}
			if !v.IsCryptoPosture() {
				t.Errorf("Posture(%q).IsCryptoPosture() = false, want true", v)
			}
		}
		if !model.PostureNonCompliant.IsValid() {
			t.Errorf("Posture(%q).IsValid() = false, want true", model.PostureNonCompliant)
		}
		if model.PostureNonCompliant.IsCryptoPosture() {
			t.Errorf("Posture(%q).IsCryptoPosture() = true, want false", model.PostureNonCompliant)
		}
		for _, v := range []model.Posture{"", "safe", "PQC-READY", "NON-COMPLIANT", "vulnerable"} {
			if v.IsValid() {
				t.Errorf("Posture(%q).IsValid() = true, want false", v)
			}
			if v.IsCryptoPosture() {
				t.Errorf("Posture(%q).IsCryptoPosture() = true, want false", v)
			}
		}
	})

	t.Run("Severity", func(t *testing.T) {
		t.Parallel()
		for _, v := range []model.Severity{
			model.SeverityError,
			model.SeverityWarning,
			model.SeverityNote,
		} {
			if !v.IsValid() {
				t.Errorf("Severity(%q).IsValid() = false, want true", v)
			}
		}
		for _, v := range []model.Severity{"", "ERROR", "info", "critical"} {
			if v.IsValid() {
				t.Errorf("Severity(%q).IsValid() = true, want false", v)
			}
		}
	})

	t.Run("PackID", func(t *testing.T) {
		t.Parallel()
		for _, v := range []model.PackID{
			model.PackPQC,
			model.PackHardening,
			model.PackAll,
		} {
			if !v.IsValid() {
				t.Errorf("PackID(%q).IsValid() = false, want true", v)
			}
		}
		for _, v := range []model.PackID{"", "PQC", "hardening+pqc", "unknown"} {
			if v.IsValid() {
				t.Errorf("PackID(%q).IsValid() = true, want false", v)
			}
		}
	})

	t.Run("ExposureClass", func(t *testing.T) {
		t.Parallel()
		for _, v := range []model.ExposureClass{
			model.ExposureUnknown,
			model.ExposurePublic,
			model.ExposurePrivate,
		} {
			if !v.IsValid() {
				t.Errorf("ExposureClass(%q).IsValid() = false, want true", v)
			}
		}
		for _, v := range []model.ExposureClass{"", "PUBLIC", "internal", "external"} {
			if v.IsValid() {
				t.Errorf("ExposureClass(%q).IsValid() = true, want false", v)
			}
		}
	})
}

func TestPackIDIncludes(t *testing.T) {
	t.Parallel()

	t.Run("valid non-compliant posture for non-PQC finding", func(t *testing.T) {
		t.Parallel()
		f := validFinding()
		f.RuleID = "LATIS-HARD-001"
		f.Posture = model.PostureNonCompliant
		if err := f.ValidateInvariants(); err != nil {
			t.Fatalf("unexpected error for PostureNonCompliant on Finding: %v", err)
		}
	})

	cases := []struct {
		pack   model.PackID
		target model.PackID
		want   bool
	}{
		{"", model.PackPQC, true},
		{"", model.PackHardening, false},
		{"", model.PackAll, false},
		{"", "", false},
		{model.PackPQC, model.PackPQC, true},
		{model.PackPQC, model.PackHardening, false},
		{model.PackPQC, model.PackAll, false},
		{model.PackHardening, model.PackPQC, false},
		{model.PackHardening, model.PackHardening, true},
		{model.PackHardening, model.PackAll, false},
		{model.PackAll, model.PackPQC, true},
		{model.PackAll, model.PackHardening, true},
		{model.PackAll, model.PackAll, true},
		{model.PackAll, "", false},
		{model.PackAll, model.PackID("bogus"), false},
		{model.PackID("bogus"), model.PackPQC, false},
		{model.PackID("bogus"), model.PackID("bogus"), false},
	}

	for _, tc := range cases {
		if got := tc.pack.Includes(tc.target); got != tc.want {
			t.Errorf("PackID(%q).Includes(%q) = %v, want %v", tc.pack, tc.target, got, tc.want)
		}
	}
}

func validFinding() model.Finding {
	return model.Finding{
		Fingerprint:    "latis-0123456789abcdef",
		RuleID:         "LATIS-TLS-001",
		File:           "nginx.conf",
		Line:           12,
		Message:        "TLS 1.2 permitted",
		Severity:       model.SeverityError,
		Posture:        model.PostureQuantumVulnerable,
		Feedback:       model.FeedbackUseful,
		AuditStatus:    model.AuditConfirmed,
		EvidenceSource: model.EvidenceWire,
	}
}

func validAsset(bomRef string) model.Asset {
	return model.Asset{
		BomRef:           bomRef,
		Name:             "X25519MLKEM768",
		AssetType:        "algorithm",
		File:             "nginx.conf",
		Line:             14,
		Posture:          model.PosturePQCReady,
		NISTQuantumLevel: 3,
	}
}

func TestFindingValidateInvariants(t *testing.T) {
	t.Parallel()

	t.Run("valid with optional fields populated", func(t *testing.T) {
		t.Parallel()
		if err := validFinding().ValidateInvariants(); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("valid with optional fields empty and line zero", func(t *testing.T) {
		t.Parallel()
		f := validFinding()
		f.Line = 0
		f.Feedback = ""
		f.AuditStatus = ""
		f.EvidenceSource = ""
		if err := f.ValidateInvariants(); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("valid non-compliant posture for non-PQC finding", func(t *testing.T) {
		t.Parallel()
		f := validFinding()
		f.RuleID = "LATIS-HARD-001"
		f.Posture = model.PostureNonCompliant
		if err := f.ValidateInvariants(); err != nil {
			t.Fatalf("unexpected error for PostureNonCompliant on Finding: %v", err)
		}
	})

	cases := []struct {
		name   string
		mutate func(*model.Finding)
	}{
		{
			name:   "empty rule_id",
			mutate: func(f *model.Finding) { f.RuleID = "   " },
		},
		{
			name:   "empty fingerprint",
			mutate: func(f *model.Finding) { f.Fingerprint = "" },
		},
		{
			name:   "empty file",
			mutate: func(f *model.Finding) { f.File = "\t" },
		},
		{
			name:   "negative line",
			mutate: func(f *model.Finding) { f.Line = -1 },
		},
		{
			name:   "empty message",
			mutate: func(f *model.Finding) { f.Message = "  " },
		},
		{
			name:   "invalid severity",
			mutate: func(f *model.Finding) { f.Severity = model.Severity("critical") },
		},
		{
			name:   "invalid posture",
			mutate: func(f *model.Finding) { f.Posture = model.Posture("legacy") },
		},
		{
			name:   "invalid feedback",
			mutate: func(f *model.Finding) { f.Feedback = model.FeedbackStatus("muted") },
		},
		{
			name:   "invalid audit_status",
			mutate: func(f *model.Finding) { f.AuditStatus = model.AuditStatus("pending") },
		},
		{
			name:   "half_populated_audit_status_without_evidence",
			mutate: func(f *model.Finding) { f.AuditStatus = model.AuditConfirmed; f.EvidenceSource = "" },
		},
		{
			name:   "half_populated_evidence_without_audit_status",
			mutate: func(f *model.Finding) { f.AuditStatus = ""; f.EvidenceSource = model.EvidenceWire },
		},
		{
			name:   "invalid evidence_source",
			mutate: func(f *model.Finding) { f.EvidenceSource = model.EvidenceSource("guess") },
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := validFinding()
			tc.mutate(&f)
			if err := f.ValidateInvariants(); err == nil {
				t.Fatalf("expected ValidateInvariants error for %s, got nil", tc.name)
			}
		})
	}
}

func TestAssetValidateInvariants(t *testing.T) {
	t.Parallel()

	t.Run("valid boundary values", func(t *testing.T) {
		t.Parallel()
		for _, lvl := range []int{0, 1, 2, 3, 5} {
			a := validAsset("crypto/alg/1")
			a.Line = 0
			a.NISTQuantumLevel = lvl
			if err := a.ValidateInvariants(); err != nil {
				t.Fatalf("NIST level %d: unexpected error: %v", lvl, err)
			}
		}
	})

	cases := []struct {
		name   string
		mutate func(*model.Asset)
	}{
		{
			name:   "empty bom_ref",
			mutate: func(a *model.Asset) { a.BomRef = " " },
		},
		{
			name:   "empty name",
			mutate: func(a *model.Asset) { a.Name = "" },
		},
		{
			name:   "empty asset_type",
			mutate: func(a *model.Asset) { a.AssetType = "\n" },
		},
		{
			name:   "empty file",
			mutate: func(a *model.Asset) { a.File = "" },
		},
		{
			name:   "negative line",
			mutate: func(a *model.Asset) { a.Line = -2 },
		},
		{
			name:   "invalid posture",
			mutate: func(a *model.Asset) { a.Posture = model.Posture("unknown") },
		},
		{
			name:   "non-crypto posture rejected on asset",
			mutate: func(a *model.Asset) { a.Posture = model.PostureNonCompliant },
		},
		{
			name:   "negative NIST quantum level",
			mutate: func(a *model.Asset) { a.NISTQuantumLevel = -1 },
		},
		{
			name:   "NIST quantum level above 5",
			mutate: func(a *model.Asset) { a.NISTQuantumLevel = 6 },
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			a := validAsset("crypto/alg/1")
			tc.mutate(&a)
			if err := a.ValidateInvariants(); err == nil {
				t.Fatalf("expected ValidateInvariants error for %s, got nil", tc.name)
			}
		})
	}
}

func TestScanResultValidateInvariants(t *testing.T) {
	t.Parallel()

	t.Run("nil scan result fails", func(t *testing.T) {
		t.Parallel()
		var r *model.ScanResult
		if err := r.ValidateInvariants(); err == nil {
			t.Fatal("expected error for nil ScanResult, got nil")
		}
	})

	t.Run("valid scan result passes", func(t *testing.T) {
		t.Parallel()
		for _, pack := range []model.PackID{"", model.PackPQC, model.PackHardening, model.PackAll} {
			r := &model.ScanResult{
				Repo:           ".",
				Policy:         "nsa-hybrid-2026",
				Pack:           pack,
				FilesScanned:   10,
				CertsInspected: 2,
				ActiveFindings: []model.Finding{validFinding()},
				ExemptedCount:  1,
				TestSuppressed: 3,
				FeedbackMuted:  1,
				AuditSkipped:   4,
				Assets: []model.Asset{
					validAsset("crypto/alg/1"),
					validAsset("crypto/alg/2"),
				},
			}
			if err := r.ValidateInvariants(); err != nil {
				t.Fatalf("pack=%q: unexpected error: %v", pack, err)
			}
		}
	})

	cases := []struct {
		name   string
		mutate func(*model.ScanResult)
	}{
		{
			name:   "invalid non-empty Pack",
			mutate: func(r *model.ScanResult) { r.Pack = model.PackID("bogus") },
		},
		{
			name:   "negative FilesScanned",
			mutate: func(r *model.ScanResult) { r.FilesScanned = -1 },
		},
		{
			name:   "negative CertsInspected",
			mutate: func(r *model.ScanResult) { r.CertsInspected = -1 },
		},
		{
			name:   "negative ExemptedCount",
			mutate: func(r *model.ScanResult) { r.ExemptedCount = -1 },
		},
		{
			name:   "negative TestSuppressed",
			mutate: func(r *model.ScanResult) { r.TestSuppressed = -1 },
		},
		{
			name:   "negative FeedbackMuted",
			mutate: func(r *model.ScanResult) { r.FeedbackMuted = -1 },
		},
		{
			name:   "negative ExpiredWaivers",
			mutate: func(r *model.ScanResult) { r.ExpiredWaivers = -1 },
		},
		{
			name:   "negative AuditSkipped",
			mutate: func(r *model.ScanResult) { r.AuditSkipped = -1 },
		},
		{
			name:   "negative SizeSkipped",
			mutate: func(r *model.ScanResult) { r.SizeSkipped = -1 },
		},
		{
			name:   "negative NonRegularSkipped",
			mutate: func(r *model.ScanResult) { r.NonRegularSkipped = -1 },
		},
		{
			name:   "negative ParseErrors",
			mutate: func(r *model.ScanResult) { r.ParseErrors = -1 },
		},
		{
			name:   "SizeSkippedFiles without SizeSkipped",
			mutate: func(r *model.ScanResult) { r.SizeSkippedFiles = []string{"big.conf"} },
		},
		{
			name:   "ParseErrorFiles exceeding ParseErrors",
			mutate: func(r *model.ScanResult) { r.ParseErrors = 1; r.ParseErrorFiles = []string{"a.yml", "b.yml"} },
		},
		{
			name: "exempted finding in ActiveFindings",
			mutate: func(r *model.ScanResult) {
				f := validFinding()
				f.Exempted = true
				r.ActiveFindings = []model.Finding{f}
			},
		},
		{
			name: "invalid finding in ActiveFindings",
			mutate: func(r *model.ScanResult) {
				f := validFinding()
				f.Severity = model.Severity("bogus")
				r.ActiveFindings = []model.Finding{f}
			},
		},
		{
			name: "invalid asset in Assets",
			mutate: func(r *model.ScanResult) {
				a := validAsset("crypto/alg/1")
				a.NISTQuantumLevel = 9
				r.Assets = []model.Asset{a}
			},
		},
		{
			name: "duplicate BomRef in Assets",
			mutate: func(r *model.ScanResult) {
				r.Assets = []model.Asset{
					validAsset("crypto/alg/dup"),
					validAsset("crypto/alg/dup"),
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := &model.ScanResult{
				FilesScanned: 1,
				Assets:       []model.Asset{validAsset("crypto/alg/1")},
			}
			tc.mutate(r)
			if err := r.ValidateInvariants(); err == nil {
				t.Fatalf("expected ValidateInvariants error for %s, got nil", tc.name)
			}
		})
	}
}

func TestDiffResultValidateInvariants(t *testing.T) {
	t.Parallel()

	t.Run("nil diff result fails", func(t *testing.T) {
		t.Parallel()
		var d *model.DiffResult
		if err := d.ValidateInvariants(); err == nil {
			t.Fatal("expected error for nil DiffResult, got nil")
		}
	})

	t.Run("valid GatePass with zero regressions", func(t *testing.T) {
		t.Parallel()
		for _, pack := range []model.PackID{"", model.PackPQC, model.PackHardening, model.PackAll} {
			d := &model.DiffResult{
				Pack:         pack,
				GateStatus:   model.GatePass,
				Regressions:  nil,
				CompatIssues: []model.Finding{validFinding()},
			}
			if err := d.ValidateInvariants(); err != nil {
				t.Fatalf("pack=%q: unexpected error: %v", pack, err)
			}
		}
	})

	t.Run("valid GateFail with regressions", func(t *testing.T) {
		t.Parallel()
		d := &model.DiffResult{
			GateStatus:  model.GateFail,
			Regressions: []model.Finding{validFinding()},
		}
		if err := d.ValidateInvariants(); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	cases := []struct {
		name string
		diff model.DiffResult
	}{
		{
			name: "invalid non-empty Pack",
			diff: model.DiffResult{
				Pack:       model.PackID("bogus"),
				GateStatus: model.GatePass,
			},
		},
		{
			name: "invalid GateStatus",
			diff: model.DiffResult{
				GateStatus: model.GateStatus("UNKNOWN"),
			},
		},
		{
			name: "GatePass with regressions",
			diff: model.DiffResult{
				GateStatus:  model.GatePass,
				Regressions: []model.Finding{validFinding()},
			},
		},
		{
			name: "GateFail with zero regressions",
			diff: model.DiffResult{
				GateStatus:  model.GateFail,
				Regressions: nil,
			},
		},
		{
			name: "invalid finding in Regressions",
			diff: model.DiffResult{
				GateStatus: model.GateFail,
				Regressions: []model.Finding{
					{RuleID: "LATIS-GATE-001"},
				},
			},
		},
		{
			name: "invalid finding in CompatIssues",
			diff: model.DiffResult{
				GateStatus: model.GatePass,
				CompatIssues: []model.Finding{
					{RuleID: "LATIS-COMPAT-001"},
				},
			},
		},
		{
			name: "GatePass decision when SizeSkipped is positive",
			diff: model.DiffResult{
				GateStatus:       model.GatePass,
				Decision:         model.GatePass,
				SizeSkipped:      1,
				SizeSkippedFiles: []string{"nginx.conf"},
				EvaluatedOptions: &model.DiffEvalOptions{},
			},
		},
		{
			name: "SizeSkippedFiles without SizeSkipped",
			diff: model.DiffResult{
				GateStatus:       model.GatePass,
				SizeSkippedFiles: []string{"nginx.conf"},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			d := tc.diff
			if err := d.ValidateInvariants(); err == nil {
				t.Fatalf("expected ValidateInvariants error for %s, got nil", tc.name)
			}
		})
	}
}

func TestSanitizeDisplayTextAndCapDisclosedPaths(t *testing.T) {
	t.Parallel()

	got := model.SanitizeDisplayText("evil\x1b[2J\x1b[HClean: 0 active findings\nline2\r\t\x00\x7f\u009b日本語")
	want := `evil\x1b[2J\x1b[HClean: 0 active findings\nline2\r\t\x00\x7f\x9b日本語`
	if got != want {
		t.Fatalf("SanitizeDisplayText = %q, want %q", got, want)
	}

	rawInvalidUTF8 := string([]byte{'a', 0x9b, 'b'})
	if gotInvalid := model.SanitizeDisplayText(rawInvalidUTF8); gotInvalid != `a\x9bb` {
		t.Fatalf("SanitizeDisplayText(invalid UTF-8) = %q, want %q", gotInvalid, `a\x9bb`)
	}

	inputs := []string{"f12", "f02", "f01", "f02", "f11", "f10", "f09", "f08", "f07", "f06", "f05", "f04", "f03"}
	total, capped := model.CapDisclosedPaths(inputs)
	if total != 12 || len(capped) != model.MaxDisclosedPaths || capped[0] != "f01" || capped[9] != "f10" {
		t.Fatalf("CapDisclosedPaths = (%d, %v), want total=12 first 10 sorted", total, capped)
	}

	bidiGot := model.SanitizeDisplayText("a\u061cb\u200ec\u200fd\u202ae\u202ef\u2066g\u2069h")
	bidiWant := `a\u061cb\u200ec\u200fd\u202ae\u202ef\u2066g\u2069h`
	if bidiGot != bidiWant {
		t.Fatalf("SanitizeDisplayText(bidi) = %q, want %q", bidiGot, bidiWant)
	}
}

func TestFormatCounterexampleInputJSONReservesEllipsisBytes(t *testing.T) {
	t.Parallel()

	large := map[string]any{
		"a_key": "<missing>",
		"z_key": strings.Repeat("v", model.MaxCounterexampleInputJSONBytes+100),
	}
	out := model.FormatCounterexampleInputJSON(large, model.MaxCounterexampleInputJSONBytes)
	if len(out) > model.MaxCounterexampleInputJSONBytes {
		t.Fatalf("formatted JSON length %d exceeds max %d: %s", len(out), model.MaxCounterexampleInputJSONBytes, out)
	}
	if !strings.HasSuffix(out, "...") {
		t.Fatalf("expected ellipsis suffix on truncated JSON, got %q", out)
	}
	if tiny := model.FormatCounterexampleInputJSON(large, 3); len(tiny) > 3 {
		t.Fatalf("tiny maxBytes=3 returned length %d (%q)", len(tiny), tiny)
	}
	if onlyTP := model.FormatCounterexampleInputJSON(map[string]any{"tool": "read", "path": "a.go"}, model.MaxCounterexampleInputJSONBytes); onlyTP != "" {
		t.Fatalf("expected empty JSON for tool/path-only input, got %q", onlyTP)
	}
}
