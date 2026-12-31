package receipt_test

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/receipt"
)

func makeValidTraceCoverage(subject string) *receipt.TraceCoverage {
	return &receipt.TraceCoverage{
		Schema:           receipt.TraceCoverageSchemaVersion,
		EvidenceKind:     model.EvidencePassedTest,
		Subject:          subject,
		TraceDigest:      receipt.SHA256Digest([]byte("trace:" + subject)),
		MatchedSteps:     604,
		TotalSteps:       604,
		FieldsChecked:    12,
		FieldsTotal:      12,
		ActionsCovered:   []string{"advance_clock", "claim", "crash_recover", "observe_rollout", "reap", "reconcile", "release", "renew"},
		ActionsTotal:     8,
		NegativeControls: 1,
	}
}

func TestTraceCoverageReceiptRoundTrip(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name     string
		subject  string
		obID     string
		topLevel bool
	}{
		{
			name:    "fleet quint subject on obligation",
			subject: "formal/fleet_concurrency.qnt",
			obID:    "fleet.concurrency.trace",
		},
		{
			name:     "mcp manifest subject on obligation and top level",
			subject:  ".latis/mcp-manifest.json",
			obID:     "mcp.manifest.trace",
			topLevel: true,
		},
	}

	for _, tcCase := range cases {
		t.Run(tcCase.name, func(t *testing.T) {
			t.Parallel()

			cov := makeValidTraceCoverage(tcCase.subject)
			if tcCase.subject == ".latis/mcp-manifest.json" {
				cov.MatchedSteps = 14
				cov.TotalSteps = 14
				cov.FieldsChecked = 5
				cov.FieldsTotal = 5
				cov.ActionsCovered = []string{"initialize", "tools/call", "tools/list"}
				cov.ActionsTotal = 3
				cov.NegativeControls = 2
			}

			r := makeValidSealedReceipt(t)
			r.Obligations = append(r.Obligations, receipt.ObligationEntry{
				ID:              tcCase.obID,
				Version:         1,
				ProvenanceClass: model.ProvenanceIndependentlyVerified,
				Method:          model.MethodWorkingDirCommand,
				Outcome:         model.OutcomePassed,
				Engine:          receipt.ObligationEngine{Name: "go-test", Version: "1.26"},
				Coverage:        receipt.ObligationCoverage{CompleteForScope: true},
				Evidence: receipt.ObligationEvidence{
					Kind:   model.EvidencePassedTest,
					Digest: cov.TraceDigest,
				},
				TraceCoverage: cov,
			})
			if tcCase.topLevel {
				rawCov, err := json.Marshal(cov)
				if err != nil {
					t.Fatalf("marshal trace coverage: %v", err)
				}
				r.TraceCoverage = rawCov
			}

			if err := receipt.NormalizeAndSeal(r); err != nil {
				t.Fatalf("NormalizeAndSeal: %v", err)
			}

			nativePub, nativePriv := attestationKey(t)
			if err := receipt.SignReceipt(r, nativePriv); err != nil {
				t.Fatalf("SignReceipt: %v", err)
			}

			// Verify native JSON round-trip.
			nativeJSON, err := json.Marshal(r)
			if err != nil {
				t.Fatalf("marshal signed receipt: %v", err)
			}
			parsedNative, err := receipt.ParseReceipt(nativeJSON)
			if err != nil {
				t.Fatalf("ParseReceipt(native): %v", err)
			}
			nativeKeys := map[string]ed25519.PublicKey{receipt.SHA256Digest(nativePub): nativePub}
			if status, reasons := receipt.VerifySignature(parsedNative, nativeKeys); status != receipt.ProducerVerified {
				t.Fatalf("VerifySignature(native) = %q, reasons=%v", status, reasons)
			}

			// Verify DSSE attestation round-trip.
			dssePub, dssePriv := attestationKey(t)
			dsseRaw, err := receipt.ExportAttestation(r, dssePriv, "dsse")
			if err != nil {
				t.Fatalf("ExportAttestation(dsse): %v", err)
			}
			parsedDSSE, err := receipt.ParseReceipt(dsseRaw)
			if err != nil {
				t.Fatalf("ParseReceipt(dsse): %v", err)
			}
			allKeys := map[string]ed25519.PublicKey{
				receipt.SHA256Digest(nativePub): nativePub,
				receipt.SHA256Digest(dssePub):   dssePub,
			}
			trustedStatus, sigReasons := receipt.VerifySignature(parsedDSSE, allKeys)
			if trustedStatus != receipt.ProducerVerified {
				t.Fatalf("VerifySignature(dsse) = %q, reasons=%v", trustedStatus, sigReasons)
			}
			integrityStatus, intReasons := receipt.VerifyIntegrity(parsedDSSE)
			if integrityStatus != receipt.IntegrityValid {
				t.Fatalf("VerifyIntegrity(dsse) = %q, reasons=%v", integrityStatus, intReasons)
			}

			// Confirm TraceCoverage survived round-trip intact.
			var gotCov *receipt.TraceCoverage
			for i := range parsedDSSE.Obligations {
				if parsedDSSE.Obligations[i].ID == tcCase.obID {
					gotCov = parsedDSSE.Obligations[i].TraceCoverage
					break
				}
			}
			if gotCov == nil {
				t.Fatalf("obligation %q missing TraceCoverage after round-trip", tcCase.obID)
			}
			if gotCov.Subject != cov.Subject ||
				gotCov.TraceDigest != cov.TraceDigest ||
				gotCov.MatchedSteps != cov.MatchedSteps ||
				gotCov.TotalSteps != cov.TotalSteps ||
				gotCov.FieldsChecked != cov.FieldsChecked ||
				gotCov.FieldsTotal != cov.FieldsTotal ||
				!slices.Equal(gotCov.ActionsCovered, cov.ActionsCovered) ||
				gotCov.ActionsTotal != cov.ActionsTotal ||
				gotCov.NegativeControls != cov.NegativeControls {
				t.Fatalf("TraceCoverage mismatch after round-trip: got=%+v want=%+v", gotCov, cov)
			}

			eval := receipt.EvaluateAcceptance(receipt.AcceptanceInput{
				Receipt:                    parsedDSSE,
				Integrity:                  integrityStatus,
				GitBinding:                 receipt.GitBindingValid,
				Replay:                     receipt.ReplayMatched,
				DeterministicReplayMatched: true,
				ScopeCompleteness:          receipt.ScopeComplete,
				TrustedProducer:            trustedStatus,
			})
			if !eval.ChangeAccepted {
				t.Fatalf("EvaluateAcceptance rejected valid signed receipt: %+v", eval)
			}

			rendered := receipt.RenderVerifyText(&eval)
			if !strings.Contains(rendered, "    trace coverage: ") {
				t.Errorf("RenderVerifyText missing obligation trace coverage line:\n%s", rendered)
			}
			if !strings.Contains(rendered, "["+tcCase.subject+"]") {
				t.Errorf("RenderVerifyText missing subject %q:\n%s", tcCase.subject, rendered)
			}
			if tcCase.topLevel {
				if !strings.Contains(rendered, "Trace coverage:     14/14 steps, 5/5 fields, 3/3 actions, 2 neg controls [.latis/mcp-manifest.json] (passed_test, informational)\n") {
					t.Errorf("RenderVerifyText missing top-level Trace coverage line:\n%s", rendered)
				}
			} else if !strings.Contains(rendered, "    trace coverage: 604/604 steps, 12/12 fields, 8/8 actions, 1 neg control [formal/fleet_concurrency.qnt]\n") {
				t.Errorf("RenderVerifyText unexpected obligation trace coverage line:\n%s", rendered)
			}
		})
	}
}

func TestTraceCoverageTopLevelLegacyAndTypedValidation(t *testing.T) {
	t.Parallel()

	t.Run("untyped legacy trace_coverage payloads remain valid and render cleanly", func(t *testing.T) {
		t.Parallel()
		for _, payload := range []struct {
			name string
			raw  string
		}{
			{"untyped object", `{"covered":3}`},
			{"json array", `[1,2,3]`},
			{"json null", `null`},
		} {
			t.Run(payload.name, func(t *testing.T) {
				t.Parallel()
				in := makePassingAcceptanceInput(t)
				in.Receipt.TraceCoverage = json.RawMessage(payload.raw)
				if err := receipt.NormalizeAndSeal(in.Receipt); err != nil {
					t.Fatalf("NormalizeAndSeal untyped trace_coverage (%s): %v", payload.name, err)
				}
				raw, err := json.Marshal(in.Receipt)
				if err != nil {
					t.Fatalf("marshal: %v", err)
				}
				parsed, err := receipt.ParseReceipt(raw)
				if err != nil {
					t.Fatalf("ParseReceipt untyped trace_coverage (%s): %v", payload.name, err)
				}
				in.Receipt = parsed
				res := receipt.EvaluateAcceptance(in)
				if !res.ChangeAccepted {
					t.Fatalf("EvaluateAcceptance failed on untyped trace_coverage (%s): %+v", payload.name, res)
				}
				rendered := receipt.RenderVerifyText(&res)
				if strings.Contains(rendered, "Trace coverage:") {
					t.Errorf("RenderVerifyText should not print typed Trace coverage header for untyped JSON (%s):\n%s", payload.name, rendered)
				}
			})
		}
	})

	t.Run("top-level trace_coverage with schema key is strictly validated", func(t *testing.T) {
		t.Parallel()
		validRaw, err := json.Marshal(makeValidTraceCoverage("formal/fleet_concurrency.qnt"))
		if err != nil {
			t.Fatalf("marshal valid: %v", err)
		}

		rValid := makeValidSealedReceipt(t)
		rValid.TraceCoverage = validRaw
		if sealErr := receipt.NormalizeAndSeal(rValid); sealErr != nil {
			t.Fatalf("NormalizeAndSeal valid typed top-level trace_coverage: %v", sealErr)
		}
		rawReceipt, marshalErr := json.Marshal(rValid)
		if marshalErr != nil {
			t.Fatalf("marshal valid receipt: %v", marshalErr)
		}
		if _, parseErr := receipt.ParseReceipt(rawReceipt); parseErr != nil {
			t.Fatalf("ParseReceipt valid typed top-level trace_coverage: %v", parseErr)
		}

		invalidTopLevel := map[string]string{
			"wrong schema":                strings.Replace(string(validRaw), receipt.TraceCoverageSchemaVersion, "latis-trace-coverage/v2", 1),
			"mis-cased Schema key":        strings.Replace(string(validRaw), `"schema"`, `"Schema"`, 1),
			"uppercase SCHEMA key":        `{"SCHEMA":"latis-trace-coverage/v1","covered":3}`,
			"null schema":                 `{"schema":null,"covered":3}`,
			"unknown field":               string(validRaw[:len(validRaw)-1]) + `,"extra":1}`,
			"implementation_linked_proof": strings.Replace(string(validRaw), `"passed_test"`, `"implementation_linked_proof"`, 1),
			"checked_proof_certificate":   strings.Replace(string(validRaw), `"passed_test"`, `"checked_proof_certificate"`, 1),
			"zero total steps":            strings.Replace(string(validRaw), `"total_steps":604`, `"total_steps":0`, 1),
		}
		for name, rawTC := range invalidTopLevel {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				r := makeValidSealedReceipt(t)
				r.TraceCoverage = json.RawMessage(rawTC)
				if err := r.ValidateInvariants(); err == nil {
					t.Fatalf("ValidateInvariants accepted invalid top-level trace_coverage (%s): %s", name, rawTC)
				}
				baseRaw, err := json.Marshal(makeValidSealedReceipt(t))
				if err != nil {
					t.Fatalf("marshal base: %v", err)
				}
				withTop := string(baseRaw[:len(baseRaw)-1]) + `,"trace_coverage":` + rawTC + `}`
				if _, err := receipt.ParseReceipt([]byte(withTop)); err == nil {
					t.Fatalf("ParseReceipt accepted invalid top-level trace_coverage (%s)", name)
				}
			})
		}
	})
}

func TestTraceCoverageValidateInvariantsAndParsing(t *testing.T) {
	t.Parallel()

	t.Run("nil receiver fails", func(t *testing.T) {
		t.Parallel()
		var nilTC *receipt.TraceCoverage
		if err := nilTC.ValidateInvariants(); err == nil {
			t.Fatal("expected nil TraceCoverage.ValidateInvariants to fail")
		}
	})

	t.Run("boundary valid values pass", func(t *testing.T) {
		t.Parallel()
		tc := &receipt.TraceCoverage{
			Schema:           receipt.TraceCoverageSchemaVersion,
			EvidenceKind:     model.EvidencePassedTest,
			Subject:          strings.Repeat("s", 512),
			TraceDigest:      "sha256:" + strings.Repeat("0123456789abcdef", 4),
			MatchedSteps:     0,
			TotalSteps:       1,
			FieldsChecked:    0,
			FieldsTotal:      0,
			ActionsCovered:   []string{strings.Repeat("a", 128)},
			ActionsTotal:     1,
			NegativeControls: 0,
		}
		if err := tc.ValidateInvariants(); err != nil {
			t.Fatalf("expected boundary TraceCoverage to pass, got %v", err)
		}
		raw, err := json.Marshal(tc)
		if err != nil {
			t.Fatalf("marshal boundary: %v", err)
		}
		if _, err := receipt.ParseTraceCoverage(raw); err != nil {
			t.Fatalf("ParseTraceCoverage boundary: %v", err)
		}
	})

	invalidCases := []struct {
		name   string
		mutate func(*receipt.TraceCoverage)
	}{
		{"empty schema", func(tc *receipt.TraceCoverage) { tc.Schema = "" }},
		{"wrong schema", func(tc *receipt.TraceCoverage) { tc.Schema = "latis-trace-coverage/v2" }},
		{"empty evidence_kind", func(tc *receipt.TraceCoverage) { tc.EvidenceKind = "" }},
		{"solver_result evidence_kind", func(tc *receipt.TraceCoverage) { tc.EvidenceKind = model.EvidenceSolverResult }},
		{"replayable_obligation evidence_kind", func(tc *receipt.TraceCoverage) { tc.EvidenceKind = model.EvidenceReplayableObligation }},
		{"checked_proof_certificate evidence_kind", func(tc *receipt.TraceCoverage) { tc.EvidenceKind = model.EvidenceCheckedProofCertificate }},
		{"implementation_linked_proof evidence_kind", func(tc *receipt.TraceCoverage) { tc.EvidenceKind = model.EvidenceImplementationLinkedProof }},
		{"empty subject", func(tc *receipt.TraceCoverage) { tc.Subject = "" }},
		{"whitespace-only subject", func(tc *receipt.TraceCoverage) { tc.Subject = "   " }},
		{"leading space subject", func(tc *receipt.TraceCoverage) { tc.Subject = " formal/fleet_concurrency.qnt" }},
		{"trailing space subject", func(tc *receipt.TraceCoverage) { tc.Subject = "formal/fleet_concurrency.qnt " }},
		{"nul in subject", func(tc *receipt.TraceCoverage) { tc.Subject = "formal/\x00fleet.qnt" }},
		{"newline in subject", func(tc *receipt.TraceCoverage) { tc.Subject = "formal/\nfleet.qnt" }},
		{"tab in subject", func(tc *receipt.TraceCoverage) { tc.Subject = "formal/\tfleet.qnt" }},
		{"esc in subject", func(tc *receipt.TraceCoverage) { tc.Subject = "formal/\x1bfleet.qnt" }},
		{"del in subject", func(tc *receipt.TraceCoverage) { tc.Subject = "formal/\x7ffleet.qnt" }},
		{"c1 control in subject", func(tc *receipt.TraceCoverage) { tc.Subject = "formal/\u009bfleet.qnt" }},
		{"invalid utf8 subject", func(tc *receipt.TraceCoverage) { tc.Subject = "formal/\xfffleet.qnt" }},
		{"subject over 512 bytes", func(tc *receipt.TraceCoverage) { tc.Subject = strings.Repeat("a", 513) }},
		{"empty digest", func(tc *receipt.TraceCoverage) { tc.TraceDigest = "" }},
		{"missing sha256 prefix", func(tc *receipt.TraceCoverage) { tc.TraceDigest = strings.Repeat("a", 64) }},
		{"uppercase prefix", func(tc *receipt.TraceCoverage) { tc.TraceDigest = "SHA256:" + strings.Repeat("a", 64) }},
		{"uppercase hex digest", func(tc *receipt.TraceCoverage) { tc.TraceDigest = "sha256:" + strings.Repeat("A", 64) }},
		{"short 40-char digest", func(tc *receipt.TraceCoverage) { tc.TraceDigest = "sha256:" + strings.Repeat("a", 40) }},
		{"short 63-char digest", func(tc *receipt.TraceCoverage) { tc.TraceDigest = "sha256:" + strings.Repeat("a", 63) }},
		{"long 65-char digest", func(tc *receipt.TraceCoverage) { tc.TraceDigest = "sha256:" + strings.Repeat("a", 65) }},
		{"non-hex digest", func(tc *receipt.TraceCoverage) { tc.TraceDigest = "sha256:" + strings.Repeat("g", 64) }},
		{"zero total_steps", func(tc *receipt.TraceCoverage) { tc.MatchedSteps = 0; tc.TotalSteps = 0 }},
		{"negative total_steps", func(tc *receipt.TraceCoverage) { tc.MatchedSteps = 0; tc.TotalSteps = -1 }},
		{"negative matched_steps", func(tc *receipt.TraceCoverage) { tc.MatchedSteps = -1 }},
		{"matched_steps exceeds total_steps", func(tc *receipt.TraceCoverage) { tc.MatchedSteps = tc.TotalSteps + 1 }},
		{"negative fields_total", func(tc *receipt.TraceCoverage) { tc.FieldsChecked = 0; tc.FieldsTotal = -1 }},
		{"negative fields_checked", func(tc *receipt.TraceCoverage) { tc.FieldsChecked = -1 }},
		{"fields_checked exceeds fields_total", func(tc *receipt.TraceCoverage) { tc.FieldsChecked = tc.FieldsTotal + 1 }},
		{"negative actions_total", func(tc *receipt.TraceCoverage) { tc.ActionsCovered = nil; tc.ActionsTotal = -1 }},
		{"actions_covered exceeds actions_total", func(tc *receipt.TraceCoverage) { tc.ActionsTotal = len(tc.ActionsCovered) - 1 }},
		{"unsorted actions", func(tc *receipt.TraceCoverage) { tc.ActionsCovered = []string{"renew", "claim"}; tc.ActionsTotal = 2 }},
		{"duplicate actions", func(tc *receipt.TraceCoverage) { tc.ActionsCovered = []string{"claim", "claim"}; tc.ActionsTotal = 2 }},
		{"empty action", func(tc *receipt.TraceCoverage) { tc.ActionsCovered = []string{""}; tc.ActionsTotal = 1 }},
		{"padded action", func(tc *receipt.TraceCoverage) { tc.ActionsCovered = []string{" claim"}; tc.ActionsTotal = 1 }},
		{"control char in action", func(tc *receipt.TraceCoverage) { tc.ActionsCovered = []string{"claim\n"}; tc.ActionsTotal = 1 }},
		{"del char in action", func(tc *receipt.TraceCoverage) { tc.ActionsCovered = []string{"cla\x7fim"}; tc.ActionsTotal = 1 }},
		{"c1 control in action", func(tc *receipt.TraceCoverage) { tc.ActionsCovered = []string{"cla\u0085im"}; tc.ActionsTotal = 1 }},
		{"invalid utf8 action", func(tc *receipt.TraceCoverage) { tc.ActionsCovered = []string{"\xff"}; tc.ActionsTotal = 1 }},
		{"action over 128 bytes", func(tc *receipt.TraceCoverage) {
			tc.ActionsCovered = []string{strings.Repeat("x", 129)}
			tc.ActionsTotal = 1
		}},
		{"negative negative_controls", func(tc *receipt.TraceCoverage) { tc.NegativeControls = -1 }},
	}

	for _, ic := range invalidCases {
		t.Run(ic.name, func(t *testing.T) {
			t.Parallel()
			tc := makeValidTraceCoverage("formal/fleet_concurrency.qnt")
			ic.mutate(tc)
			if err := tc.ValidateInvariants(); err == nil {
				t.Fatalf("TraceCoverage.ValidateInvariants unexpectedly accepted %s", ic.name)
			}

			r := makeValidSealedReceipt(t)
			r.Obligations = append(r.Obligations, receipt.ObligationEntry{
				ID:              "trace.invalid",
				ProvenanceClass: model.ProvenanceIndependentlyVerified,
				Method:          model.MethodWorkingDirCommand,
				Outcome:         model.OutcomePassed,
				Engine:          receipt.ObligationEngine{Name: "go-test"},
				Coverage:        receipt.ObligationCoverage{CompleteForScope: true},
				Evidence:        receipt.ObligationEvidence{Kind: model.EvidencePassedTest},
				TraceCoverage:   tc,
			})
			if err := r.ValidateInvariants(); err == nil {
				t.Fatalf("Receipt.ValidateInvariants unexpectedly accepted invalid obligation trace_coverage (%s)", ic.name)
			}
		})
	}

	t.Run("obligation evidence.kind mismatch rejected", func(t *testing.T) {
		t.Parallel()
		for _, kind := range []model.EvidenceKind{
			model.EvidenceSolverResult,
			model.EvidenceReplayableObligation,
			model.EvidenceCheckedProofCertificate,
			model.EvidenceImplementationLinkedProof,
		} {
			r := makeValidSealedReceipt(t)
			r.Obligations = append(r.Obligations, receipt.ObligationEntry{
				ID:              "trace.tier-mismatch",
				ProvenanceClass: model.ProvenanceIndependentlyVerified,
				Method:          model.MethodWorkingDirCommand,
				Outcome:         model.OutcomePassed,
				Engine:          receipt.ObligationEngine{Name: "go-test"},
				Coverage:        receipt.ObligationCoverage{CompleteForScope: true},
				Evidence:        receipt.ObligationEvidence{Kind: kind},
				TraceCoverage:   makeValidTraceCoverage("formal/fleet_concurrency.qnt"),
			})
			if err := r.ValidateInvariants(); err == nil {
				t.Fatalf("Receipt.ValidateInvariants accepted trace_coverage on obligation with evidence.kind=%q", kind)
			}
		}
	})

	t.Run("ParseTraceCoverage rejects strict JSON violations", func(t *testing.T) {
		t.Parallel()
		validRaw, err := json.Marshal(makeValidTraceCoverage("formal/fleet_concurrency.qnt"))
		if err != nil {
			t.Fatalf("marshal valid: %v", err)
		}
		badJSON := map[string][]byte{
			"unknown field":    []byte(string(validRaw[:len(validRaw)-1]) + `,"extra":true}`),
			"mis-cased field":  bytes.Replace(validRaw, []byte(`"schema"`), []byte(`"Schema"`), 1),
			"duplicate key":    bytes.Replace(validRaw, []byte(`"total_steps":604`), []byte(`"total_steps":604,"total_steps":604`), 1),
			"trailing object":  append(bytes.Clone(validRaw), []byte(` {}`)...),
			"trailing scalar":  append(bytes.Clone(validRaw), []byte(` true`)...),
			"nul byte":         append(bytes.Clone(validRaw[:len(validRaw)-1]), 0, '}'),
			"invalid utf8":     bytes.Replace(validRaw, []byte("fleet_concurrency.qnt"), []byte("fleet_\xff.qnt"), 1),
			"null literal":     []byte(`null`),
			"empty object":     []byte(`{}`),
			"array literal":    []byte(`[]`),
			"untyped coverage": []byte(`{"covered":3}`),
		}
		for name, raw := range badJSON {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				if _, parseErr := receipt.ParseTraceCoverage(raw); parseErr == nil {
					t.Fatalf("ParseTraceCoverage accepted %s", name)
				}
			})
		}

		// Unknown field nested inside Receipt.Obligations[].TraceCoverage must also fail ParseReceipt.
		r := makeValidSealedReceipt(t)
		r.Obligations = []receipt.ObligationEntry{
			{
				ID:              "trace.strict",
				ProvenanceClass: model.ProvenanceIndependentlyVerified,
				Method:          model.MethodWorkingDirCommand,
				Outcome:         model.OutcomePassed,
				Engine:          receipt.ObligationEngine{Name: "go-test"},
				Coverage:        receipt.ObligationCoverage{CompleteForScope: true},
				Evidence:        receipt.ObligationEvidence{Kind: model.EvidencePassedTest},
				TraceCoverage:   makeValidTraceCoverage("formal/fleet_concurrency.qnt"),
			},
		}
		if sealErr := receipt.NormalizeAndSeal(r); sealErr != nil {
			t.Fatalf("NormalizeAndSeal: %v", sealErr)
		}
		rRaw, marshalErr := json.Marshal(r)
		if marshalErr != nil {
			t.Fatalf("marshal receipt: %v", marshalErr)
		}
		mutated := bytes.Replace(rRaw, []byte(`"negative_controls":1`), []byte(`"negative_controls":1,"unexpected":true`), 1)
		if bytes.Equal(mutated, rRaw) {
			t.Fatal("failed to inject unknown field into obligation trace_coverage")
		}
		if _, parseErr := receipt.ParseReceipt(mutated); parseErr == nil {
			t.Fatal("ParseReceipt accepted unknown field inside obligation trace_coverage")
		}
	})

	t.Run("missing required fields and explicit nulls rejected in both ParseTraceCoverage and ParseReceipt", func(t *testing.T) {
		t.Parallel()
		baseMap := map[string]any{
			"schema":            receipt.TraceCoverageSchemaVersion,
			"evidence_kind":     string(model.EvidencePassedTest),
			"subject":           "formal/fleet_concurrency.qnt",
			"trace_digest":      receipt.SHA256Digest([]byte("trace:strict")),
			"matched_steps":     10,
			"total_steps":       10,
			"fields_checked":    4,
			"fields_total":      4,
			"actions_covered":   []string{"claim"},
			"actions_total":     1,
			"negative_controls": 1,
		}
		marshalMap := func(m map[string]any) []byte {
			t.Helper()
			b, err := json.Marshal(m)
			if err != nil {
				t.Fatalf("marshal map: %v", err)
			}
			return b
		}
		wrapInReceipt := func(rawTC []byte) []byte {
			t.Helper()
			r := makeValidSealedReceipt(t)
			r.Obligations = []receipt.ObligationEntry{
				{
					ID:              "trace.strict.fields",
					ProvenanceClass: model.ProvenanceIndependentlyVerified,
					Method:          model.MethodWorkingDirCommand,
					Outcome:         model.OutcomePassed,
					Engine:          receipt.ObligationEngine{Name: "go-test"},
					Coverage:        receipt.ObligationCoverage{CompleteForScope: true},
					Evidence:        receipt.ObligationEvidence{Kind: model.EvidencePassedTest},
				},
			}
			rawR, err := json.Marshal(r)
			if err != nil {
				t.Fatalf("marshal receipt: %v", err)
			}
			needle := []byte(`"evidence":{"kind":"passed_test"}`)
			repl := append(bytes.Clone(needle), []byte(`,"trace_coverage":`)...)
			repl = append(repl, rawTC...)
			out := bytes.Replace(rawR, needle, repl, 1)
			if bytes.Equal(out, rawR) {
				t.Fatal("failed to splice trace_coverage into obligation JSON")
			}
			return out
		}

		// Valid when actions_covered is omitted and actions_total >= 0.
		omittedActions := make(map[string]any, len(baseMap))
		for k, v := range baseMap {
			if k != "actions_covered" {
				omittedActions[k] = v
			}
		}
		omittedRaw := marshalMap(omittedActions)
		parsedOmitted, err := receipt.ParseTraceCoverage(omittedRaw)
		if err != nil {
			t.Fatalf("ParseTraceCoverage rejected valid omitted actions_covered: %v", err)
		}
		if len(parsedOmitted.ActionsCovered) != 0 {
			t.Fatalf("expected empty ActionsCovered when omitted, got %v", parsedOmitted.ActionsCovered)
		}
		if _, parseErr := receipt.ParseReceipt(wrapInReceipt(omittedRaw)); parseErr != nil {
			t.Fatalf("ParseReceipt rejected valid obligation with omitted actions_covered: %v", parseErr)
		}

		requiredKeys := []string{
			"schema",
			"evidence_kind",
			"subject",
			"trace_digest",
			"matched_steps",
			"total_steps",
			"fields_checked",
			"fields_total",
			"actions_total",
			"negative_controls",
		}
		for _, key := range requiredKeys {
			t.Run("missing_"+key, func(t *testing.T) {
				t.Parallel()
				m := make(map[string]any, len(baseMap))
				for k, v := range baseMap {
					if k != key {
						m[k] = v
					}
				}
				raw := marshalMap(m)
				if _, parseErr := receipt.ParseTraceCoverage(raw); parseErr == nil {
					t.Fatalf("ParseTraceCoverage accepted missing required field %q", key)
				}
				if _, parseErr := receipt.ParseReceipt(wrapInReceipt(raw)); parseErr == nil {
					t.Fatalf("ParseReceipt accepted obligation trace_coverage missing required field %q", key)
				}
			})
			t.Run("null_"+key, func(t *testing.T) {
				t.Parallel()
				m := make(map[string]any, len(baseMap))
				for k, v := range baseMap {
					m[k] = v
				}
				m[key] = nil
				raw := marshalMap(m)
				if _, parseErr := receipt.ParseTraceCoverage(raw); parseErr == nil {
					t.Fatalf("ParseTraceCoverage accepted null required field %q", key)
				}
				if _, parseErr := receipt.ParseReceipt(wrapInReceipt(raw)); parseErr == nil {
					t.Fatalf("ParseReceipt accepted obligation trace_coverage with null required field %q", key)
				}
			})
		}

		for name, mut := range map[string]func(map[string]any){
			"null_actions_covered": func(m map[string]any) { m["actions_covered"] = nil },
			"null_action_element":  func(m map[string]any) { m["actions_covered"] = []any{"claim", nil} },
		} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				m := make(map[string]any, len(baseMap))
				for k, v := range baseMap {
					m[k] = v
				}
				mut(m)
				raw := marshalMap(m)
				if _, parseErr := receipt.ParseTraceCoverage(raw); parseErr == nil {
					t.Fatalf("ParseTraceCoverage accepted %s", name)
				}
				if _, parseErr := receipt.ParseReceipt(wrapInReceipt(raw)); parseErr == nil {
					t.Fatalf("ParseReceipt accepted obligation trace_coverage with %s", name)
				}
			})
		}
	})

	t.Run("contradictory incomplete trace_coverage rejected on satisfied or complete obligation", func(t *testing.T) {
		t.Parallel()
		for _, tcCase := range []struct {
			name     string
			outcome  model.CheckOutcome
			complete bool
			wantErr  bool
		}{
			{"passed and complete", model.OutcomePassed, true, true},
			{"passed and incomplete scope", model.OutcomePassed, false, true},
			{"proven and incomplete scope", model.OutcomeProven, false, true},
			{"failed and complete scope", model.OutcomeFailed, true, true},
			{"unknown and complete scope", model.OutcomeUnknown, true, true},
			{"failed and incomplete scope allowed", model.OutcomeFailed, false, false},
			{"unknown and incomplete scope allowed", model.OutcomeUnknown, false, false},
		} {
			t.Run(tcCase.name, func(t *testing.T) {
				t.Parallel()
				cov := makeValidTraceCoverage("formal/fleet_concurrency.qnt")
				cov.MatchedSteps = cov.TotalSteps - 1
				r := makeValidSealedReceipt(t)
				r.Obligations = append(r.Obligations, receipt.ObligationEntry{
					ID:              "trace.partial",
					ProvenanceClass: model.ProvenanceIndependentlyVerified,
					Method:          model.MethodWorkingDirCommand,
					Outcome:         tcCase.outcome,
					Engine:          receipt.ObligationEngine{Name: "go-test"},
					Coverage:        receipt.ObligationCoverage{CompleteForScope: tcCase.complete},
					Evidence:        receipt.ObligationEvidence{Kind: model.EvidencePassedTest},
					TraceCoverage:   cov,
				})
				invErr := r.ValidateInvariants()
				if tcCase.wantErr && invErr == nil {
					t.Fatalf("Receipt.ValidateInvariants unexpectedly accepted incomplete trace_coverage for %s", tcCase.name)
				}
				if !tcCase.wantErr && invErr != nil {
					t.Fatalf("Receipt.ValidateInvariants unexpectedly rejected incomplete trace_coverage for %s: %v", tcCase.name, invErr)
				}
			})
		}
	})
}

func TestTraceCoverageDoesNotElevateAcceptance(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name  string
		setup func(*receipt.Receipt)
	}{
		{
			name: "outcome unknown with valid trace coverage",
			setup: func(r *receipt.Receipt) {
				r.Obligations = append(r.Obligations, receipt.ObligationEntry{
					ID:              "fleet.trace.unknown",
					ProvenanceClass: model.ProvenanceIndependentlyVerified,
					Method:          model.MethodWorkingDirCommand,
					Outcome:         model.OutcomeUnknown,
					ReasonCode:      model.ReasonIncompleteInputs,
					Engine:          receipt.ObligationEngine{Name: "go-test"},
					Coverage:        receipt.ObligationCoverage{CompleteForScope: true},
					Evidence:        receipt.ObligationEvidence{Kind: model.EvidencePassedTest},
					TraceCoverage:   makeValidTraceCoverage("formal/fleet_concurrency.qnt"),
				})
			},
		},
		{
			name: "observed provenance with valid trace coverage",
			setup: func(r *receipt.Receipt) {
				r.Obligations = append(r.Obligations, receipt.ObligationEntry{
					ID:              "fleet.trace.observed",
					ProvenanceClass: model.ProvenanceObserved,
					Method:          model.MethodWorkingDirCommand,
					Outcome:         model.OutcomePassed,
					Engine:          receipt.ObligationEngine{Name: "go-test"},
					Coverage:        receipt.ObligationCoverage{CompleteForScope: true},
					Evidence:        receipt.ObligationEvidence{Kind: model.EvidencePassedTest},
					TraceCoverage:   makeValidTraceCoverage("formal/fleet_concurrency.qnt"),
				})
			},
		},
		{
			name: "incomplete scope with valid trace coverage",
			setup: func(r *receipt.Receipt) {
				r.Obligations = append(r.Obligations, receipt.ObligationEntry{
					ID:              "fleet.trace.incomplete",
					ProvenanceClass: model.ProvenanceIndependentlyVerified,
					Method:          model.MethodWorkingDirCommand,
					Outcome:         model.OutcomePassed,
					Engine:          receipt.ObligationEngine{Name: "go-test"},
					Coverage:        receipt.ObligationCoverage{CompleteForScope: false, Unsupported: []string{"reap"}},
					Evidence:        receipt.ObligationEvidence{Kind: model.EvidencePassedTest},
					TraceCoverage:   makeValidTraceCoverage("formal/fleet_concurrency.qnt"),
				})
			},
		},
		{
			name: "quint builtin binding cannot be satisfied by passed_test trace coverage",
			setup: func(r *receipt.Receipt) {
				r.ProofConfig = &receipt.ProofConfig{QuintDir: "formal"}
				r.Obligations = append(r.Obligations, receipt.ObligationEntry{
					ID:              "quint.spec.verify",
					ProvenanceClass: model.ProvenanceIndependentlyVerified,
					Method:          model.MethodWorkingDirCommand,
					Outcome:         model.OutcomeProven,
					Scope:           "quint-spec/v1",
					Engine:          receipt.ObligationEngine{Name: "quint"},
					Coverage:        receipt.ObligationCoverage{CompleteForScope: true},
					Evidence:        receipt.ObligationEvidence{Kind: model.EvidencePassedTest},
					TraceCoverage:   makeValidTraceCoverage("formal/fleet_concurrency.qnt"),
				})
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			in := makePassingAcceptanceInput(t)
			tc.setup(in.Receipt)
			if err := receipt.NormalizeAndSeal(in.Receipt); err != nil {
				t.Fatalf("NormalizeAndSeal: %v", err)
			}
			res := receipt.EvaluateAcceptance(in)
			if res.ChangeAccepted {
				t.Fatalf("EvaluateAcceptance unexpectedly accepted %s: %+v", tc.name, res)
			}
		})
	}
}

func TestRenderVerifyTextSanitizesTraceCoverageSubject(t *testing.T) {
	t.Parallel()

	r := makeValidSealedReceipt(t)
	r.Obligations = []receipt.ObligationEntry{
		{
			ID:              "fleet.trace.display",
			ProvenanceClass: model.ProvenanceIndependentlyVerified,
			Method:          model.MethodWorkingDirCommand,
			Outcome:         model.OutcomePassed,
			Engine:          receipt.ObligationEngine{Name: "go-test"},
			Coverage:        receipt.ObligationCoverage{CompleteForScope: true},
			Evidence:        receipt.ObligationEvidence{Kind: model.EvidencePassedTest},
			TraceCoverage: &receipt.TraceCoverage{
				Schema:           receipt.TraceCoverageSchemaVersion,
				EvidenceKind:     model.EvidencePassedTest,
				Subject:          "formal/\x1b[31mfleet.qnt\nChange accepted:    yes",
				TraceDigest:      receipt.SHA256Digest([]byte("trace")),
				MatchedSteps:     10,
				TotalSteps:       10,
				FieldsChecked:    2,
				FieldsTotal:      2,
				ActionsCovered:   []string{"claim"},
				ActionsTotal:     1,
				NegativeControls: 1,
			},
		},
	}

	res := &receipt.VerifyResult{
		Receipt:           r,
		Integrity:         receipt.IntegrityInvalid,
		GitBinding:        receipt.GitBindingInvalid,
		Replay:            receipt.ReplayNotPerformed,
		ScopeCompleteness: receipt.ScopeNarrowed,
		TrustedProducer:   receipt.ProducerNotEstablished,
		Obligations: []receipt.ObligationSummary{
			{
				ID:           "fleet.trace.display",
				Outcome:      model.OutcomePassed,
				EvidenceKind: model.EvidencePassedTest,
			},
		},
		ChangeAccepted: false,
	}

	got := receipt.RenderVerifyText(res)
	if strings.ContainsRune(got, '\x1b') {
		t.Fatalf("RenderVerifyText emitted raw ESC in trace coverage:\n%s", got)
	}
	if strings.Contains(got, "\nChange accepted:    yes") {
		t.Fatalf("RenderVerifyText allowed newline header spoofing via trace coverage subject:\n%s", got)
	}
	wantLine := `    trace coverage: 10/10 steps, 2/2 fields, 1/1 actions, 1 neg control [formal/\x1b[31mfleet.qnt\nChange accepted:    yes]`
	if !strings.Contains(got, wantLine) {
		t.Fatalf("RenderVerifyText missing sanitized trace coverage line %q:\n%s", wantLine, got)
	}
}

func TestTraceCoverageDecodeErrorsCleanPrefixAndNoWireLeak(t *testing.T) {
	t.Parallel()

	validRaw, err := json.Marshal(makeValidTraceCoverage("formal/fleet_concurrency.qnt"))
	if err != nil {
		t.Fatalf("marshal valid: %v", err)
	}

	cases := []struct {
		name           string
		raw            []byte
		wantField      string
		handledByOuter bool
	}{
		{
			name:      "string_for_int_matched_steps",
			raw:       bytes.Replace(validRaw, []byte(`"matched_steps":604`), []byte(`"matched_steps":"ten"`), 1),
			wantField: "matched_steps",
		},
		{
			name:      "int_for_string_subject",
			raw:       bytes.Replace(validRaw, []byte(`"subject":"formal/fleet_concurrency.qnt"`), []byte(`"subject":42`), 1),
			wantField: "subject",
		},
		{
			name:      "int_element_in_actions_covered",
			raw:       bytes.Replace(validRaw, []byte(`"advance_clock"`), []byte(`123`), 1),
			wantField: "actions_covered",
		},
		{
			name:      "unknown_field",
			raw:       []byte(string(validRaw[:len(validRaw)-1]) + `,"extra":true}`),
			wantField: "extra",
		},
		{
			name:           "duplicate_key",
			raw:            bytes.Replace(validRaw, []byte(`"total_steps":604`), []byte(`"total_steps":604,"total_steps":604`), 1),
			wantField:      "total_steps",
			handledByOuter: true,
		},
	}

	checkErr := func(t *testing.T, label string, gotErr error, wantField string, wantTraceLabel bool) {
		t.Helper()
		if gotErr == nil {
			t.Fatalf("%s unexpectedly succeeded", label)
		}
		msg := gotErr.Error()
		if strings.Contains(msg, "traceCoverageWire") {
			t.Errorf("%s leaked unexported struct name traceCoverageWire: %s", label, msg)
		}
		if count := strings.Count(msg, "decode strict JSON:"); count > 1 {
			t.Errorf("%s repeated 'decode strict JSON:' %d times: %s", label, count, msg)
		}
		if !strings.Contains(msg, wantField) {
			t.Errorf("%s expected %q in error, got: %s", label, wantField, msg)
		}
		if wantTraceLabel && !strings.Contains(msg, "trace_coverage") {
			t.Errorf("%s expected trace_coverage in error, got: %s", label, msg)
		}
	}

	for _, tcCase := range cases {
		t.Run(tcCase.name, func(t *testing.T) {
			t.Parallel()
			if bytes.Equal(tcCase.raw, validRaw) {
				t.Fatalf("test fixture mutation for %s did not change input", tcCase.name)
			}

			_, parseErr := receipt.ParseTraceCoverage(tcCase.raw)
			checkErr(t, "ParseTraceCoverage", parseErr, tcCase.wantField, !tcCase.handledByOuter)

			// Direct json.Unmarshal should also stay clean without decode strict JSON prefix or wire leak.
			var direct receipt.TraceCoverage
			unmarshalErr := json.Unmarshal(tcCase.raw, &direct)
			checkErr(t, "json.Unmarshal", unmarshalErr, tcCase.wantField, true)
			if strings.Contains(unmarshalErr.Error(), "decode strict JSON:") {
				t.Errorf("json.Unmarshal unexpectedly included decode strict JSON prefix: %s", unmarshalErr)
			}

			// Nested inside an obligation parsed via ParseReceipt.
			r := makeValidSealedReceipt(t)
			r.Obligations = []receipt.ObligationEntry{{
				ID:              "trace.decode.err",
				ProvenanceClass: model.ProvenanceIndependentlyVerified,
				Method:          model.MethodWorkingDirCommand,
				Outcome:         model.OutcomePassed,
				Engine:          receipt.ObligationEngine{Name: "go-test"},
				Coverage:        receipt.ObligationCoverage{CompleteForScope: true},
				Evidence:        receipt.ObligationEvidence{Kind: model.EvidencePassedTest},
			}}
			rawR, mErr := json.Marshal(r)
			if mErr != nil {
				t.Fatalf("marshal receipt: %v", mErr)
			}
			needle := []byte(`"evidence":{"kind":"passed_test"}`)
			repl := append(bytes.Clone(needle), []byte(`,"trace_coverage":`)...)
			repl = append(repl, tcCase.raw...)
			nestedRaw := bytes.Replace(rawR, needle, repl, 1)
			_, receiptErr := receipt.ParseReceipt(nestedRaw)
			checkErr(t, "ParseReceipt(obligation)", receiptErr, tcCase.wantField, !tcCase.handledByOuter)
		})
	}
}
