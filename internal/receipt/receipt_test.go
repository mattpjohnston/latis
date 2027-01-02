package receipt_test

import (
	"encoding/json"
	"errors"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/receipt"
)

func makePassingCoreChecks() []receipt.CheckEntry {
	core := receipt.DefaultCoreChecks()
	checks := make([]receipt.CheckEntry, 0, len(core))
	for _, name := range core {
		checks = append(checks, receipt.CheckEntry{
			Name:           name,
			Passed:         true,
			Outcome:        model.OutcomePassed,
			EvidenceMethod: model.MethodDeterministicGitTree,
		})
	}
	return checks
}

func makeValidSealedReceipt(t *testing.T) *receipt.Receipt {
	t.Helper()
	r := &receipt.Receipt{
		Schema:              receipt.SchemaVersion,
		ProvenanceClass:     model.ProvenanceIndependentlyVerified,
		CreatedAt:           "2026-04-01T12:00:00Z",
		EvaluationTimestamp: "2026-04-01T12:00:01.123456Z",
		LatisVersion:        "0.4.0",
		Policy:              "nist-2030",
		PolicyDigest:        "sha256:" + strings.Repeat("a", 64),
		Pack:                model.PackPQC,
		Repo:                "example/repo",
		BaseRef:             "main",
		HeadRef:             "feature/pqc",
		BaseSHA:             strings.Repeat("1", 40),
		HeadCommitSHA:       strings.Repeat("2", 40),
		HeadTreeSHA:         strings.Repeat("3", 40),
		StepID:              "step-1",
		ApprovedTargets:     []string{"tls/server.go", "cmd/app.go"},
		TargetFiles:         []string{"cmd/app.go", "tls/server.go"},
		Rules:               []string{"LATIS-TLS-002", "LATIS-TLS-001"},
		ChangedFiles:        []string{"tls/server.go", "cmd/app.go"},
		ExecutionContext: receipt.ExecutionContext{
			Mode:             "passive",
			SemanticsVersion: receipt.SemanticsVersion,
			Assumptions:      []string{"git-objects-immutable", "clock-utc"},
		},
		Checks: makePassingCoreChecks(),
		Obligations: []receipt.ObligationEntry{
			{
				ID:              "proof_1a",
				Version:         1,
				ProvenanceClass: model.ProvenanceIndependentlyVerified,
				Method:          model.MethodSATSMT,
				Outcome:         model.OutcomeProven,
				Engine:          receipt.ObligationEngine{Name: "z3", Version: "4.13.0"},
				Coverage:        receipt.ObligationCoverage{CompleteForScope: true},
				Evidence:        receipt.ObligationEvidence{Kind: model.EvidenceSolverResult, Digest: "sha256:" + strings.Repeat("b", 64)},
			},
		},
		Verdict: model.VerifyVerdictPassed,
	}
	if err := receipt.NormalizeAndSeal(r); err != nil {
		t.Fatalf("NormalizeAndSeal: %v", err)
	}
	return r
}

func makePassingAcceptanceInput(t *testing.T) receipt.AcceptanceInput {
	t.Helper()
	r := makeValidSealedReceipt(t)
	return receipt.AcceptanceInput{
		Receipt:                    r,
		Integrity:                  receipt.IntegrityValid,
		GitBinding:                 receipt.GitBindingValid,
		Replay:                     receipt.ReplayMatched,
		DeterministicReplayMatched: true,
		ScopeCompleteness:          receipt.ScopeComplete,
		TrustedProducer:            receipt.ProducerNotEstablished,
	}
}

func TestCanonicalJSONDeterminismAndValidation(t *testing.T) {
	t.Parallel()

	t.Run("sorts map keys in UTF-8 byte order without whitespace", func(t *testing.T) {
		t.Parallel()
		first := map[string]any{
			"é": 1,
			"a": map[string]any{"z": true, "A": false},
			"Z": []any{map[string]any{"b": 2, "a": 1}, "x<y&z"},
		}
		second := json.RawMessage(`{
			"Z": [ { "a": 1, "b": 2 }, "x<y&z" ],
			"a": { "A": false, "z": true },
			"é": 1
		}`)

		b1, err := receipt.CanonicalJSON(first)
		if err != nil {
			t.Fatalf("CanonicalJSON(first): %v", err)
		}
		b2, err := receipt.CanonicalJSON(second)
		if err != nil {
			t.Fatalf("CanonicalJSON(second): %v", err)
		}
		want := `{"Z":[{"a":1,"b":2},"x<y&z"],"a":{"A":false,"z":true},"é":1}`
		if string(b1) != want {
			t.Fatalf("CanonicalJSON(first) = %s, want %s", b1, want)
		}
		if string(b2) != want {
			t.Fatalf("CanonicalJSON(second) = %s, want %s", b2, want)
		}

		d1, err := receipt.CanonicalDigest(first)
		if err != nil {
			t.Fatalf("CanonicalDigest(first): %v", err)
		}
		d2 := receipt.SHA256Digest(b1)
		if d1 != d2 {
			t.Fatalf("CanonicalDigest %q != SHA256Digest %q", d1, d2)
		}
		if !strings.HasPrefix(d1, "sha256:") || len(d1) != len("sha256:")+64 {
			t.Fatalf("unexpected digest format %q", d1)
		}
	})

	t.Run("normalizes equivalent JSON numbers and preserves exact large integers", func(t *testing.T) {
		t.Parallel()
		zeroForms := []any{
			json.RawMessage(`{"n":0}`),
			json.RawMessage(`{"n":-0}`),
			json.RawMessage(`{"n":-0.0}`),
			json.RawMessage(`{"n":-0e0}`),
			json.RawMessage(`{"n":0.00}`),
			map[string]any{"n": math.Copysign(0, -1)},
		}
		for i, val := range zeroForms {
			got, err := receipt.CanonicalJSON(val)
			if err != nil {
				t.Fatalf("zero form %d: %v", i, err)
			}
			if string(got) != `{"n":0}` {
				t.Fatalf("zero form %d = %s, want {\"n\":0}", i, got)
			}
		}

		hundredForms := []any{
			json.RawMessage(`{"n":100}`),
			json.RawMessage(`{"n":1e2}`),
			json.RawMessage(`{"n":1.00e2}`),
			json.RawMessage(`{"n":100.00}`),
			json.RawMessage(`{"n":1000e-1}`),
		}
		for i, val := range hundredForms {
			got, err := receipt.CanonicalJSON(val)
			if err != nil {
				t.Fatalf("hundred form %d: %v", i, err)
			}
			if string(got) != `{"n":100}` {
				t.Fatalf("hundred form %d = %s, want {\"n\":100}", i, got)
			}
		}

		exactCases := []struct {
			raw  string
			want string
		}{
			{raw: `{"n":1.00}`, want: `{"n":1}`},
			{raw: `{"n":1.50}`, want: `{"n":1.5}`},
			{raw: `{"n":15e-1}`, want: `{"n":1.5}`},
			{raw: `{"n":-0.0050}`, want: `{"n":-0.005}`},
			{raw: `{"n":0.0000001}`, want: `{"n":1e-7}`},
			{raw: `{"n":1e-7}`, want: `{"n":1e-7}`},
			{raw: `{"n":9223372036854775807}`, want: `{"n":9223372036854775807}`},
			{raw: `{"n":-9223372036854775808}`, want: `{"n":-9223372036854775808}`},
			{raw: `{"n":1234567890123456789012345}`, want: `{"n":1234567890123456789012345}`},
		}
		for _, tc := range exactCases {
			got, err := receipt.CanonicalJSON(json.RawMessage(tc.raw))
			if err != nil {
				t.Fatalf("CanonicalJSON(%s): %v", tc.raw, err)
			}
			if string(got) != tc.want {
				t.Fatalf("CanonicalJSON(%s) = %s, want %s", tc.raw, got, tc.want)
			}
		}

		b, err := receipt.CanonicalJSON(map[string]any{"max": int64(math.MaxInt64)})
		if err != nil {
			t.Fatalf("CanonicalJSON(MaxInt64): %v", err)
		}
		if string(b) != `{"max":9223372036854775807}` {
			t.Fatalf("got %s, want %s", b, `{"max":9223372036854775807}`)
		}
	})

	t.Run("rejects NaN Inf overflow duplicates and trailing tokens", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name string
			val  any
		}{
			{name: "nan_float", val: map[string]any{"x": math.NaN()}},
			{name: "pos_inf_float", val: map[string]any{"x": math.Inf(1)}},
			{name: "neg_inf_float", val: map[string]any{"x": math.Inf(-1)}},
			{name: "overflow_json_number", val: json.Number("1e999")},
			{name: "nan_json_number", val: json.Number("NaN")},
			{name: "raw_trailing_token", val: json.RawMessage(`{"a":1} {"b":2}`)},
			{name: "raw_duplicate_key", val: json.RawMessage(`{"a":1,"a":2}`)},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				if _, err := receipt.CanonicalJSON(tc.val); err == nil {
					t.Errorf("CanonicalJSON(%s) unexpectedly succeeded", tc.name)
				}
			})
		}
	})
}

func TestDecodeStrictJSON(t *testing.T) {
	t.Parallel()

	type inner struct {
		Value int `json:"value"`
	}
	type sample struct {
		Name  string  `json:"name"`
		Inner *inner  `json:"inner,omitempty"`
		Items []inner `json:"items,omitempty"`
	}

	t.Run("accepts valid nested object with trailing whitespace and reused key names across objects", func(t *testing.T) {
		t.Parallel()
		var dst sample
		data := []byte("{\"name\":\"ok\",\"inner\":{\"value\":1},\"items\":[{\"value\":2},{\"value\":3}]} \n\t ")
		if err := receipt.DecodeStrictJSON(data, &dst); err != nil {
			t.Fatalf("DecodeStrictJSON valid input failed: %v", err)
		}
		if dst.Name != "ok" || dst.Inner == nil || dst.Inner.Value != 1 || len(dst.Items) != 2 {
			t.Fatalf("unexpected decoded value: %+v", dst)
		}
	})

	rejectCases := []struct {
		name string
		data []byte
	}{
		{name: "empty", data: []byte("")},
		{name: "whitespace_only", data: []byte("   \n\t  ")},
		{name: "nul_byte_trailing", data: []byte("{\"name\":\"ok\"}\x00")},
		{name: "nul_byte_inside_string", data: []byte("{\"name\":\"o\x00k\"}")},
		{name: "duplicate_top_level_key", data: []byte(`{"name":"a","name":"b"}`)},
		{name: "case_insensitive_duplicate_key", data: []byte(`{"name":"a","Name":"b"}`)},
		{name: "miscased_single_struct_field", data: []byte(`{"Name":"a"}`)},
		{name: "duplicate_nested_object_key", data: []byte(`{"name":"a","inner":{"value":1,"value":2}}`)},
		{name: "case_insensitive_duplicate_nested_key", data: []byte(`{"name":"a","inner":{"value":1,"Value":2}}`)},
		{name: "duplicate_key_inside_array_object", data: []byte(`{"name":"a","items":[{"value":1},{"value":2,"value":3}]}`)},
		{name: "unknown_field", data: []byte(`{"name":"a","extra":true}`)},
		{name: "unknown_nested_field", data: []byte(`{"name":"a","inner":{"value":1,"extra":2}}`)},
		{name: "trailing_object", data: []byte(`{"name":"a"}{"name":"b"}`)},
		{name: "trailing_number", data: []byte(`{"name":"a"} 123`)},
		{name: "trailing_garbage", data: []byte(`{"name":"a"} junk`)},
		{name: "trailing_comma", data: []byte(`{"name":"a"},`)},
	}

	for _, tc := range rejectCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var dst sample
			if err := receipt.DecodeStrictJSON(tc.data, &dst); err == nil {
				t.Errorf("DecodeStrictJSON(%s) unexpectedly succeeded with %+v", tc.name, dst)
			}
		})
	}

	t.Run("rejects folded receipt and manifest keys while supporting map targets", func(t *testing.T) {
		t.Parallel()
		r := makeValidSealedReceipt(t)
		rawReceipt, err := json.Marshal(r)
		if err != nil {
			t.Fatalf("json.Marshal receipt: %v", err)
		}

		// Duplicate case-folded verdict key.
		dupVerdict := strings.Replace(string(rawReceipt), `"verdict":"passed"`, `"verdict":"failed","Verdict":"passed"`, 1)
		if _, err := receipt.ParseReceipt([]byte(dupVerdict)); err == nil {
			t.Error("ParseReceipt accepted case-insensitive duplicate verdict key")
		}

		// Duplicate case-folded nested challenger.authoritative key.
		dupChallenger := strings.Replace(string(rawReceipt), `"verdict":"passed"`, `"verdict":"passed","challenger":{"authoritative":true,"Authoritative":false,"verdict":"confirmed"}`, 1)
		if _, err := receipt.ParseReceipt([]byte(dupChallenger)); err == nil {
			t.Error("ParseReceipt accepted case-insensitive duplicate challenger.authoritative key")
		}

		// Unicode simple-fold spoof of schema key (long s U+017F folds to 's').
		unicodeFoldSchema := strings.Replace(string(rawReceipt), `"schema":`, "\"\u017fchema\":", 1)
		if _, err := receipt.ParseReceipt([]byte(unicodeFoldSchema)); err == nil {
			t.Error("ParseReceipt accepted Unicode case-folded schema key")
		}

		// Manifest case-folded duplicate key.
		if _, err := receipt.ParseRequiredManifest([]byte(`{"schema":"latis-required-checks/v1","allow_scope_override":false,"Allow_Scope_Override":true}`)); err == nil {
			t.Error("ParseRequiredManifest accepted case-insensitive duplicate allow_scope_override key")
		}

		// Map targets allow distinct mixed-case keys but reject case-insensitive duplicates.
		var mapDst map[string]int
		if err := receipt.DecodeStrictJSON([]byte(`{"Alpha":1,"beta":2}`), &mapDst); err != nil {
			t.Fatalf("DecodeStrictJSON distinct mixed-case map keys failed: %v", err)
		}
		if mapDst["Alpha"] != 1 || mapDst["beta"] != 2 {
			t.Fatalf("unexpected map result: %+v", mapDst)
		}
		var dupMap map[string]int
		if err := receipt.DecodeStrictJSON([]byte(`{"alpha":1,"Alpha":2}`), &dupMap); err == nil {
			t.Error("DecodeStrictJSON accepted case-insensitive duplicate map key")
		}
	})
}

func TestReadConfinedFile(t *testing.T) {
	t.Parallel()

	outsideDir := t.TempDir()
	outsideSecret := filepath.Join(outsideDir, "secret.txt")
	if err := os.WriteFile(outsideSecret, []byte("outside-secret"), 0o600); err != nil {
		t.Fatalf("write outside secret: %v", err)
	}

	rootDir := t.TempDir()
	subDir := filepath.Join(rootDir, ".latis")
	if err := os.MkdirAll(subDir, 0o700); err != nil {
		t.Fatalf("mkdir .latis: %v", err)
	}
	validFile := filepath.Join(subDir, "required-checks.json")
	payload := []byte(`{"schema":"latis-required-checks/v1"}`)
	if err := os.WriteFile(validFile, payload, 0o600); err != nil {
		t.Fatalf("write valid file: %v", err)
	}

	nestedDir := filepath.Join(rootDir, "a", "b")
	if err := os.MkdirAll(nestedDir, 0o700); err != nil {
		t.Fatalf("mkdir a/b: %v", err)
	}
	nestedFile := filepath.Join(nestedDir, "c.json")
	if err := os.WriteFile(nestedFile, payload, 0o600); err != nil {
		t.Fatalf("write nested file: %v", err)
	}

	if err := os.Symlink(outsideSecret, filepath.Join(rootDir, "escape-link.json")); err != nil {
		t.Fatalf("symlink outside: %v", err)
	}
	if err := os.Symlink(validFile, filepath.Join(rootDir, "internal-link.json")); err != nil {
		t.Fatalf("symlink inside: %v", err)
	}
	if err := os.Symlink(subDir, filepath.Join(rootDir, "linked-dir")); err != nil {
		t.Fatalf("symlink dir: %v", err)
	}
	if err := os.Symlink(nestedDir, filepath.Join(rootDir, "a", "linked-b")); err != nil {
		t.Fatalf("symlink nested dir: %v", err)
	}
	symlinkRootParent := t.TempDir()
	symlinkRoot := filepath.Join(symlinkRootParent, "linked-root")
	if err := os.Symlink(rootDir, symlinkRoot); err != nil {
		t.Fatalf("symlink root: %v", err)
	}

	t.Run("reads regular confined files across single and multi-segment paths", func(t *testing.T) {
		t.Parallel()
		got, err := receipt.ReadConfinedFile(rootDir, ".latis/required-checks.json", int64(len(payload)))
		if err != nil {
			t.Fatalf("ReadConfinedFile valid file: %v", err)
		}
		if string(got) != string(payload) {
			t.Fatalf("got %q, want %q", got, payload)
		}
		gotNested, err := receipt.ReadConfinedFile(rootDir, "a/b/c.json", int64(len(payload)))
		if err != nil {
			t.Fatalf("ReadConfinedFile nested file: %v", err)
		}
		if string(gotNested) != string(payload) {
			t.Fatalf("got nested %q, want %q", gotNested, payload)
		}
	})

	t.Run("preserves os.ErrNotExist for missing files", func(t *testing.T) {
		t.Parallel()
		_, err := receipt.ReadConfinedFile(rootDir, ".latis/missing.json", 1024)
		if !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected os.ErrNotExist, got %v", err)
		}
	})

	rejectCases := []struct {
		name     string
		root     string
		rel      string
		maxBytes int64
	}{
		{name: "oversize_by_one_byte", root: rootDir, rel: ".latis/required-checks.json", maxBytes: int64(len(payload) - 1)},
		{name: "zero_max_bytes", root: rootDir, rel: ".latis/required-checks.json", maxBytes: 0},
		{name: "empty_root", root: "", rel: ".latis/required-checks.json", maxBytes: 1024},
		{name: "nul_in_root", root: rootDir + "\x00", rel: ".latis/required-checks.json", maxBytes: 1024},
		{name: "empty_rel", root: rootDir, rel: "", maxBytes: 1024},
		{name: "dot_rel", root: rootDir, rel: ".", maxBytes: 1024},
		{name: "nul_in_rel", root: rootDir, rel: ".latis/required\x00.json", maxBytes: 1024},
		{name: "absolute_path", root: rootDir, rel: validFile, maxBytes: 1024},
		{name: "leading_space_absolute_path", root: rootDir, rel: " /etc/passwd", maxBytes: 1024},
		{name: "trailing_space_rel_path", root: rootDir, rel: ".latis/required-checks.json ", maxBytes: 1024},
		{name: "windows_drive_relative_upper", root: rootDir, rel: "C:required-checks.json", maxBytes: 1024},
		{name: "windows_drive_relative_lower", root: rootDir, rel: "c:.latis/required-checks.json", maxBytes: 1024},
		{name: "backslash_path", root: rootDir, rel: `.latis\required-checks.json`, maxBytes: 1024},
		{name: "parent_traversal", root: rootDir, rel: "../secret.txt", maxBytes: 1024},
		{name: "mid_path_traversal", root: rootDir, rel: ".latis/../.latis/required-checks.json", maxBytes: 1024},
		{name: "symlink_root", root: symlinkRoot, rel: ".latis/required-checks.json", maxBytes: 1024},
		{name: "symlink_root_trailing_slash", root: symlinkRoot + "/", rel: ".latis/required-checks.json", maxBytes: 1024},
		{name: "symlink_outside_root", root: rootDir, rel: "escape-link.json", maxBytes: 1024},
		{name: "symlink_inside_root", root: rootDir, rel: "internal-link.json", maxBytes: 1024},
		{name: "symlinked_parent_dir", root: rootDir, rel: "linked-dir/required-checks.json", maxBytes: 1024},
		{name: "symlinked_nested_dir", root: rootDir, rel: "a/linked-b/c.json", maxBytes: 1024},
		{name: "directory_not_regular_file", root: rootDir, rel: ".latis", maxBytes: 1024},
	}

	for _, tc := range rejectCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if data, err := receipt.ReadConfinedFile(tc.root, tc.rel, tc.maxBytes); err == nil {
				t.Errorf("ReadConfinedFile(%s) unexpectedly succeeded with %d bytes", tc.name, len(data))
			}
		})
	}
}

func TestReceiptSealIntegrityAndTamperRejection(t *testing.T) {
	t.Parallel()

	t.Run("normalizes set slices deterministically and preserves integrity across JSON and signature", func(t *testing.T) {
		t.Parallel()
		r1 := makeValidSealedReceipt(t)

		r2 := makeValidSealedReceipt(t)
		r2.ApprovedTargets = []string{"cmd/app.go", "tls/server.go", "cmd/app.go"}
		r2.TargetFiles = []string{"tls/server.go", "cmd/app.go"}
		r2.Rules = []string{"LATIS-TLS-001", "LATIS-TLS-002", "LATIS-TLS-001"}
		r2.ChangedFiles = []string{"cmd/app.go", "tls/server.go"}
		r2.ExecutionContext.Assumptions = []string{"clock-utc", "git-objects-immutable", "clock-utc"}
		if err := receipt.NormalizeAndSeal(r2); err != nil {
			t.Fatalf("NormalizeAndSeal r2: %v", err)
		}

		if r1.ReceiptID != r2.ReceiptID {
			t.Fatalf("expected deterministic ReceiptID: %q != %q", r1.ReceiptID, r2.ReceiptID)
		}
		if r1.ChecksDigest != r2.ChecksDigest {
			t.Fatalf("expected deterministic ChecksDigest: %q != %q", r1.ChecksDigest, r2.ChecksDigest)
		}
		if !slices.Equal(r2.ApprovedTargets, []string{"cmd/app.go", "tls/server.go"}) {
			t.Fatalf("ApprovedTargets not sorted/deduped: %v", r2.ApprovedTargets)
		}

		// Attaching a detached signature must not invalidate v1 integrity.
		r1.Signature = &receipt.SignatureEntry{
			Algorithm: "ed25519",
			KeyID:     "ci-signer-2026",
			Value:     "base64sigvalue",
		}
		if status, reasons := receipt.VerifyIntegrity(r1); status != receipt.IntegrityValid {
			t.Fatalf("signed receipt integrity = %q (reasons=%v), want valid", status, reasons)
		}

		encoded, err := json.Marshal(r1)
		if err != nil {
			t.Fatalf("json.Marshal: %v", err)
		}
		parsed, err := receipt.ParseReceipt(encoded)
		if err != nil {
			t.Fatalf("ParseReceipt: %v", err)
		}
		if status, reasons := receipt.VerifyIntegrity(parsed); status != receipt.IntegrityValid {
			t.Fatalf("parsed receipt integrity = %q (reasons=%v), want valid", status, reasons)
		}
	})

	t.Run("rejects tampered fields checks_digest and receipt_id independently", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name   string
			mutate func(r *receipt.Receipt)
		}{
			{
				name:   "tampered_policy",
				mutate: func(r *receipt.Receipt) { r.Policy = "strict" },
			},
			{
				name:   "tampered_head_tree_sha",
				mutate: func(r *receipt.Receipt) { r.HeadTreeSHA = strings.Repeat("9", 40) },
			},
			{
				name:   "tampered_receipt_id_only",
				mutate: func(r *receipt.Receipt) { r.ReceiptID = "sha256:" + strings.Repeat("0", 64) },
			},
			{
				name:   "empty_receipt_id",
				mutate: func(r *receipt.Receipt) { r.ReceiptID = "" },
			},
			{
				name: "tampered_checks_digest_with_recomputed_receipt_id",
				mutate: func(r *receipt.Receipt) {
					r.ChecksDigest = "sha256:" + strings.Repeat("f", 64)
					unsigned := *r
					unsigned.ReceiptID = ""
					unsigned.Signature = nil
					id, err := receipt.CanonicalDigest(unsigned)
					if err != nil {
						t.Fatalf("recompute receipt_id: %v", err)
					}
					r.ReceiptID = id
				},
			},
			{
				name: "tampered_check_with_recomputed_checks_digest_only",
				mutate: func(r *receipt.Receipt) {
					r.Checks[0].Passed = false
					cd, err := receipt.CanonicalDigest(r.Checks)
					if err != nil {
						t.Fatalf("recompute checks_digest: %v", err)
					}
					r.ChecksDigest = cd
				},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				r := makeValidSealedReceipt(t)
				tc.mutate(r)
				status, reasons := receipt.VerifyIntegrity(r)
				if status != receipt.IntegrityInvalid || len(reasons) == 0 {
					t.Errorf("VerifyIntegrity(%s) = (%q, %v), want invalid with reason", tc.name, status, reasons)
				}
			})
		}
	})
}

func TestReceiptAndManifestInvariants(t *testing.T) {
	t.Parallel()

	t.Run("rejects authoritative challenger in both ValidateInvariants and ParseReceipt", func(t *testing.T) {
		t.Parallel()
		r := makeValidSealedReceipt(t)
		r.Challenger = &receipt.ChallengerEntry{
			Authoritative: true,
			Runner:        "claude",
			Model:         "opus",
			Verdict:       "confirmed",
		}
		if err := r.ValidateInvariants(); err == nil {
			t.Fatal("ValidateInvariants unexpectedly accepted authoritative challenger")
		}
		raw, err := json.Marshal(r)
		if err != nil {
			t.Fatalf("json.Marshal: %v", err)
		}
		if _, err := receipt.ParseReceipt(raw); err == nil {
			t.Fatal("ParseReceipt unexpectedly accepted authoritative challenger")
		}
	})

	t.Run("rejects invalid receipt fields", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name   string
			mutate func(r *receipt.Receipt)
		}{
			{name: "bad_schema", mutate: func(r *receipt.Receipt) { r.Schema = "latis-receipt/v99" }},
			{name: "bad_provenance", mutate: func(r *receipt.Receipt) { r.ProvenanceClass = "guessed" }},
			{name: "bad_pack", mutate: func(r *receipt.Receipt) { r.Pack = "invalid" }},
			{name: "bad_verdict", mutate: func(r *receipt.Receipt) { r.Verdict = "maybe" }},
			{name: "empty_base_sha", mutate: func(r *receipt.Receipt) { r.BaseSHA = "" }},
			{name: "mutable_ref_base_sha", mutate: func(r *receipt.Receipt) { r.BaseSHA = "HEAD" }},
			{name: "flag_injection_base_sha", mutate: func(r *receipt.Receipt) { r.BaseSHA = "--upload-pack=evil" }},
			{name: "uppercase_hex_base_sha", mutate: func(r *receipt.Receipt) { r.BaseSHA = strings.Repeat("A", 40) }},
			{name: "short_hex_base_sha", mutate: func(r *receipt.Receipt) { r.BaseSHA = strings.Repeat("a", 39) }},
			{name: "empty_head_commit", mutate: func(r *receipt.Receipt) { r.HeadCommitSHA = "" }},
			{name: "non_hex_head_commit", mutate: func(r *receipt.Receipt) { r.HeadCommitSHA = strings.Repeat("g", 40) }},
			{name: "empty_head_tree", mutate: func(r *receipt.Receipt) { r.HeadTreeSHA = "" }},
			{name: "bad_length_head_tree", mutate: func(r *receipt.Receipt) { r.HeadTreeSHA = strings.Repeat("3", 48) }},
			{name: "empty_policy", mutate: func(r *receipt.Receipt) { r.Policy = "" }},
			{name: "empty_policy_digest", mutate: func(r *receipt.Receipt) { r.PolicyDigest = "" }},
			{name: "empty_eval_timestamp", mutate: func(r *receipt.Receipt) { r.EvaluationTimestamp = "" }},
			{name: "bad_eval_timestamp", mutate: func(r *receipt.Receipt) { r.EvaluationTimestamp = "not-a-time" }},
			{name: "bad_created_at", mutate: func(r *receipt.Receipt) { r.CreatedAt = "2026-99-99" }},
			{name: "nil_checks", mutate: func(r *receipt.Receipt) { r.Checks = nil }},
			{name: "duplicate_check_name", mutate: func(r *receipt.Receipt) { r.Checks = append(r.Checks, r.Checks[0]) }},
			{name: "passed_true_with_failed_outcome", mutate: func(r *receipt.Receipt) { r.Checks[0].Passed = true; r.Checks[0].Outcome = model.OutcomeFailed }},
			{name: "passed_true_with_failure_code", mutate: func(r *receipt.Receipt) {
				r.Checks[0].Passed = true
				r.Checks[0].FailureCode = model.FailureDiffRegression
			}},
			{name: "passed_false_with_passed_outcome", mutate: func(r *receipt.Receipt) { r.Checks[0].Passed = false; r.Checks[0].Outcome = model.OutcomePassed }},
			{name: "empty_check_name", mutate: func(r *receipt.Receipt) { r.Checks[0].Name = "" }},
			{name: "bad_check_outcome", mutate: func(r *receipt.Receipt) { r.Checks[0].Outcome = "bogus" }},
			{name: "bad_check_failure_code", mutate: func(r *receipt.Receipt) { r.Checks[0].FailureCode = "bogus" }},
			{name: "bad_check_reason_code", mutate: func(r *receipt.Receipt) { r.Checks[0].ReasonCode = "bogus" }},
			{name: "bad_check_method", mutate: func(r *receipt.Receipt) { r.Checks[0].EvidenceMethod = "bogus" }},
			{name: "empty_obligation_id", mutate: func(r *receipt.Receipt) { r.Obligations[0].ID = "" }},
			{name: "duplicate_obligation_id", mutate: func(r *receipt.Receipt) { r.Obligations = append(r.Obligations, r.Obligations[0]) }},
			{name: "bad_obligation_provenance", mutate: func(r *receipt.Receipt) { r.Obligations[0].ProvenanceClass = "bogus" }},
			{name: "bad_obligation_method", mutate: func(r *receipt.Receipt) { r.Obligations[0].Method = "bogus" }},
			{name: "bad_obligation_outcome", mutate: func(r *receipt.Receipt) { r.Obligations[0].Outcome = "bogus" }},
			{name: "bad_obligation_reason", mutate: func(r *receipt.Receipt) { r.Obligations[0].ReasonCode = "bogus" }},
			{name: "bad_obligation_evidence_kind", mutate: func(r *receipt.Receipt) { r.Obligations[0].Evidence.Kind = "bogus" }},
			{name: "negative_finding_line", mutate: func(r *receipt.Receipt) { r.FindingRefs = []receipt.FindingRef{{Line: -1}} }},
			{name: "negative_agent_actions", mutate: func(r *receipt.Receipt) { r.AgentActions = &receipt.AgentActionsEntry{Count: -1} }},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				r := makeValidSealedReceipt(t)
				tc.mutate(r)
				if err := r.ValidateInvariants(); err == nil {
					t.Errorf("ValidateInvariants(%s) unexpectedly succeeded", tc.name)
				}
			})
		}

		// Accept valid 64-char SHA-256 git object hashes and reject null/missing checks in JSON.
		rSHA256 := makeValidSealedReceipt(t)
		rSHA256.BaseSHA = strings.Repeat("a", 64)
		rSHA256.HeadCommitSHA = strings.Repeat("b", 64)
		rSHA256.HeadTreeSHA = strings.Repeat("c", 64)
		if err := rSHA256.ValidateInvariants(); err != nil {
			t.Errorf("ValidateInvariants rejected valid 64-char SHA-256 hashes: %v", err)
		}

		rawNullChecks := []byte(`{
			"schema":"latis-receipt/v1",
			"provenance_class":"independently_verified",
			"evaluation_timestamp":"2026-04-01T12:00:00Z",
			"policy":"cnsa-2.0",
			"policy_digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			"pack":"pqc",
			"base_sha":"1111111111111111111111111111111111111111",
			"head_commit_sha":"2222222222222222222222222222222222222222",
			"head_tree_sha":"3333333333333333333333333333333333333333",
			"execution_context":{"mode":"passive","semantics_version":"1","has_environmental_checks":false},
			"checks":null,
			"checks_digest":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
			"verdict":"passed"
		}`)
		if _, err := receipt.ParseReceipt(rawNullChecks); err == nil {
			t.Error("ParseReceipt unexpectedly accepted checks: null")
		}
	})

	t.Run("validates required manifest schema pack and protected spec paths", func(t *testing.T) {
		t.Parallel()
		validJSON := []byte(`{
			"schema": "latis-required-checks/v1",
			"policy": "nist-2030",
			"pack": "pqc",
			"required_checks": ["diff-gate"],
			"required_obligations": ["proof_1a"],
			"protected_spec_paths": ["formal", "formal/", "formal/*.smt2", "formal/obligations.tsv"]
		}`)
		m, err := receipt.ParseRequiredManifest(validJSON)
		if err != nil {
			t.Fatalf("ParseRequiredManifest valid: %v", err)
		}
		if m.Pack != model.PackPQC {
			t.Fatalf("got pack %q, want pqc", m.Pack)
		}

		badManifests := []struct {
			name string
			raw  string
		}{
			{name: "wrong_schema", raw: `{"schema":"other/v1"}`},
			{name: "whitespace_policy", raw: `{"schema":"latis-required-checks/v1","policy":"   "}`},
			{name: "invalid_pack", raw: `{"schema":"latis-required-checks/v1","pack":"unknown"}`},
			{name: "empty_protected_path", raw: `{"schema":"latis-required-checks/v1","protected_spec_paths":[""]}`},
			{name: "traversal_protected_path", raw: `{"schema":"latis-required-checks/v1","protected_spec_paths":["../outside.smt2"]}`},
			{name: "absolute_protected_path", raw: `{"schema":"latis-required-checks/v1","protected_spec_paths":["/etc/passwd"]}`},
			{name: "drive_relative_protected_path", raw: `{"schema":"latis-required-checks/v1","protected_spec_paths":["C:formal/policy.smt2"]}`},
			{name: "double_star_glob_dir", raw: `{"schema":"latis-required-checks/v1","protected_spec_paths":["formal/**"]}`},
			{name: "double_star_glob_nested", raw: `{"schema":"latis-required-checks/v1","protected_spec_paths":["formal/**/*.smt2"]}`},
			{name: "invalid_glob_protected_path", raw: `{"schema":"latis-required-checks/v1","protected_spec_paths":["formal/[broken"]}`},
			{name: "unknown_field", raw: `{"schema":"latis-required-checks/v1","rogue":true}`},
			{name: "duplicate_key", raw: `{"schema":"latis-required-checks/v1","pack":"pqc","pack":"all"}`},
		}
		for _, tc := range badManifests {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				if _, err := receipt.ParseRequiredManifest([]byte(tc.raw)); err == nil {
					t.Errorf("ParseRequiredManifest(%s) unexpectedly succeeded", tc.name)
				}
			})
		}
	})
}

func TestCompareRequiredManifests(t *testing.T) {
	t.Parallel()

	base := &receipt.RequiredManifest{
		Schema:                 receipt.ManifestSchemaVersion,
		Policy:                 "nist-2030",
		Pack:                   model.PackPQC,
		RequiredChecks:         []string{"diff-gate", "build-test"},
		RequiredObligations:    []string{"proof_1a"},
		ProtectedSpecPaths:     []string{"formal/policy_invariants.smt2"},
		AllowScopeOverride:     false,
		AllowEnvironmentalSkip: false,
	}

	t.Run("allows monotonic strengthening and newly introduced manifests", func(t *testing.T) {
		t.Parallel()
		strengthened := &receipt.RequiredManifest{
			Schema:                 receipt.ManifestSchemaVersion,
			Policy:                 "nist-2030",
			Pack:                   model.PackAll,
			RequiredChecks:         []string{"diff-gate", "build-test", "spec-anti-drift"},
			RequiredObligations:    []string{"proof_1a", "proof_8b_receipt_acceptance"},
			ProtectedSpecPaths:     []string{"formal/policy_invariants.smt2", "scripts/verify-formal"},
			AllowScopeOverride:     false,
			AllowEnvironmentalSkip: false,
		}
		if v := receipt.CompareRequiredManifests(base, strengthened, true, true, nil); len(v) != 0 {
			t.Errorf("strengthened manifest flagged unexpected violations: %+v", v)
		}

		// Tightening flags from true -> false is allowed.
		relaxedBase := *base
		relaxedBase.AllowScopeOverride = true
		relaxedBase.AllowEnvironmentalSkip = true
		if v := receipt.CompareRequiredManifests(&relaxedBase, base, true, true, nil); len(v) != 0 {
			t.Errorf("tightening flags flagged unexpected violations: %+v", v)
		}

		// Adding a manifest when base had none is allowed.
		if v := receipt.CompareRequiredManifests(nil, base, false, true, nil); len(v) != 0 {
			t.Errorf("new manifest flagged unexpected violations: %+v", v)
		}

		// Neither base nor head present is allowed.
		if v := receipt.CompareRequiredManifests(nil, nil, false, false, nil); len(v) != 0 {
			t.Errorf("absent manifests flagged unexpected violations: %+v", v)
		}

		// Unconstrained base pack ("") allows setting any pack at head.
		unconstrainedBase := *base
		unconstrainedBase.Pack = ""
		unconstrainedBase.Policy = ""
		for _, targetPack := range []model.PackID{"", model.PackPQC, model.PackHardening, model.PackAll} {
			headPackCandidate := unconstrainedBase
			headPackCandidate.Pack = targetPack
			headPackCandidate.Policy = "nsa-hybrid-2026"
			if v := receipt.CompareRequiredManifests(&unconstrainedBase, &headPackCandidate, true, true, nil); len(v) != 0 {
				t.Errorf("unconstrained -> pack=%q flagged unexpected violations: %+v", targetPack, v)
			}
		}

		// Known policy strengthening nsa-hybrid-2026 -> quantum-leap-2027 -> cnsa-2.0 is allowed.
		nsaBase := *base
		nsaBase.Policy = "nsa-hybrid-2026"
		qlMid := *base
		qlMid.Policy = "quantum-leap-2027"
		cnsaHead := *base
		cnsaHead.Policy = "cnsa-2.0"
		if v := receipt.CompareRequiredManifests(&nsaBase, &qlMid, true, true, nil); len(v) != 0 {
			t.Errorf("nsa-hybrid-2026 -> quantum-leap-2027 flagged unexpected violations: %+v", v)
		}
		if v := receipt.CompareRequiredManifests(&qlMid, &cnsaHead, true, true, nil); len(v) != 0 {
			t.Errorf("quantum-leap-2027 -> cnsa-2.0 flagged unexpected violations: %+v", v)
		}
		if v := receipt.CompareRequiredManifests(&nsaBase, &cnsaHead, true, true, nil); len(v) != 0 {
			t.Errorf("nsa-hybrid-2026 -> cnsa-2.0 flagged unexpected violations: %+v", v)
		}
	})

	t.Run("flags deletion parse errors removals policy or pack weakening and relaxed flags", func(t *testing.T) {
		t.Parallel()

		hardeningBase := *base
		hardeningBase.Pack = model.PackHardening
		allBase := *base
		allBase.Pack = model.PackAll
		cnsaBase := *base
		cnsaBase.Policy = "cnsa-2.0"
		qlBase := *base
		qlBase.Policy = "quantum-leap-2027"

		cases := []struct {
			name        string
			base        *receipt.RequiredManifest
			head        *receipt.RequiredManifest
			basePresent bool
			headPresent bool
			parseErr    error
			wantKind    string
		}{
			{
				name:        "manifest_deleted",
				base:        base,
				head:        nil,
				basePresent: true,
				headPresent: false,
				wantKind:    "manifest_deleted",
			},
			{
				name:        "head_parse_error_with_base",
				base:        base,
				head:        nil,
				basePresent: true,
				headPresent: true,
				parseErr:    errors.New("invalid JSON"),
				wantKind:    "manifest_invalid",
			},
			{
				name:        "head_parse_error_without_base",
				base:        nil,
				head:        nil,
				basePresent: false,
				headPresent: true,
				parseErr:    errors.New("invalid JSON"),
				wantKind:    "manifest_invalid",
			},
			{
				name:        "head_nil_without_base",
				base:        nil,
				head:        nil,
				basePresent: false,
				headPresent: true,
				wantKind:    "manifest_invalid",
			},
			{
				name:        "corrupt_nil_base_fails_closed",
				base:        nil,
				head:        base,
				basePresent: true,
				headPresent: true,
				wantKind:    "manifest_invalid",
			},
			{
				name:        "required_check_removed",
				base:        base,
				head:        &receipt.RequiredManifest{Schema: receipt.ManifestSchemaVersion, Policy: base.Policy, Pack: model.PackPQC, RequiredChecks: []string{"diff-gate"}, RequiredObligations: []string{"proof_1a"}, ProtectedSpecPaths: []string{"formal/policy_invariants.smt2"}},
				basePresent: true,
				headPresent: true,
				wantKind:    "required_check_removed",
			},
			{
				name:        "required_obligation_removed",
				base:        base,
				head:        &receipt.RequiredManifest{Schema: receipt.ManifestSchemaVersion, Policy: base.Policy, Pack: model.PackPQC, RequiredChecks: []string{"diff-gate", "build-test"}, ProtectedSpecPaths: []string{"formal/policy_invariants.smt2"}},
				basePresent: true,
				headPresent: true,
				wantKind:    "required_obligation_removed",
			},
			{
				name:        "protected_spec_path_removed",
				base:        base,
				head:        &receipt.RequiredManifest{Schema: receipt.ManifestSchemaVersion, Policy: base.Policy, Pack: model.PackPQC, RequiredChecks: []string{"diff-gate", "build-test"}, RequiredObligations: []string{"proof_1a"}},
				basePresent: true,
				headPresent: true,
				wantKind:    "protected_spec_path_removed",
			},
			{
				name:        "policy_removed_from_cnsa",
				base:        &cnsaBase,
				head:        &receipt.RequiredManifest{Schema: receipt.ManifestSchemaVersion, Policy: "", Pack: model.PackPQC, RequiredChecks: base.RequiredChecks, RequiredObligations: base.RequiredObligations, ProtectedSpecPaths: base.ProtectedSpecPaths},
				basePresent: true,
				headPresent: true,
				wantKind:    "policy_removed",
			},
			{
				name:        "policy_removed_from_custom",
				base:        base,
				head:        &receipt.RequiredManifest{Schema: receipt.ManifestSchemaVersion, Policy: "", Pack: model.PackPQC, RequiredChecks: base.RequiredChecks, RequiredObligations: base.RequiredObligations, ProtectedSpecPaths: base.ProtectedSpecPaths},
				basePresent: true,
				headPresent: true,
				wantKind:    "policy_removed",
			},
			{
				name:        "policy_downgraded_cnsa_to_quantum_leap",
				base:        &cnsaBase,
				head:        &qlBase,
				basePresent: true,
				headPresent: true,
				wantKind:    "policy_weakened",
			},
			{
				name:        "policy_downgraded_quantum_leap_to_nsa_hybrid",
				base:        &qlBase,
				head:        &receipt.RequiredManifest{Schema: receipt.ManifestSchemaVersion, Policy: "nsa-hybrid-2026", Pack: model.PackPQC, RequiredChecks: base.RequiredChecks, RequiredObligations: base.RequiredObligations, ProtectedSpecPaths: base.ProtectedSpecPaths},
				basePresent: true,
				headPresent: true,
				wantKind:    "policy_weakened",
			},
			{
				name:        "policy_downgraded_cnsa_to_custom",
				base:        &cnsaBase,
				head:        base,
				basePresent: true,
				headPresent: true,
				wantKind:    "policy_weakened",
			},
			{
				name:        "custom_policy_changed_to_known",
				base:        base,
				head:        &cnsaBase,
				basePresent: true,
				headPresent: true,
				wantKind:    "policy_weakened",
			},
			{
				name:        "custom_policy_changed_to_other_custom",
				base:        base,
				head:        &receipt.RequiredManifest{Schema: receipt.ManifestSchemaVersion, Policy: "custom-relaxed", Pack: model.PackPQC, RequiredChecks: base.RequiredChecks, RequiredObligations: base.RequiredObligations, ProtectedSpecPaths: base.ProtectedSpecPaths},
				basePresent: true,
				headPresent: true,
				wantKind:    "policy_weakened",
			},
			{
				name:        "pack_all_weakened_to_pqc",
				base:        &allBase,
				head:        base,
				basePresent: true,
				headPresent: true,
				wantKind:    "pack_weakened",
			},
			{
				name:        "pack_pqc_dropped_to_unconstrained",
				base:        base,
				head:        &receipt.RequiredManifest{Schema: receipt.ManifestSchemaVersion, Policy: base.Policy, Pack: "", RequiredChecks: base.RequiredChecks, RequiredObligations: base.RequiredObligations, ProtectedSpecPaths: base.ProtectedSpecPaths},
				basePresent: true,
				headPresent: true,
				wantKind:    "pack_weakened",
			},
			{
				name:        "pack_pqc_switched_to_hardening",
				base:        base,
				head:        &hardeningBase,
				basePresent: true,
				headPresent: true,
				wantKind:    "pack_weakened",
			},
			{
				name:        "pack_hardening_dropped_to_unconstrained",
				base:        &hardeningBase,
				head:        &receipt.RequiredManifest{Schema: receipt.ManifestSchemaVersion, Policy: base.Policy, Pack: "", RequiredChecks: base.RequiredChecks, RequiredObligations: base.RequiredObligations, ProtectedSpecPaths: base.ProtectedSpecPaths},
				basePresent: true,
				headPresent: true,
				wantKind:    "pack_weakened",
			},
			{
				name:        "pack_all_dropped_to_unconstrained",
				base:        &allBase,
				head:        &receipt.RequiredManifest{Schema: receipt.ManifestSchemaVersion, Policy: base.Policy, Pack: "", RequiredChecks: base.RequiredChecks, RequiredObligations: base.RequiredObligations, ProtectedSpecPaths: base.ProtectedSpecPaths},
				basePresent: true,
				headPresent: true,
				wantKind:    "pack_weakened",
			},
			{
				name:        "allow_scope_override_relaxed",
				base:        base,
				head:        &receipt.RequiredManifest{Schema: receipt.ManifestSchemaVersion, Policy: base.Policy, Pack: model.PackPQC, RequiredChecks: base.RequiredChecks, RequiredObligations: base.RequiredObligations, ProtectedSpecPaths: base.ProtectedSpecPaths, AllowScopeOverride: true},
				basePresent: true,
				headPresent: true,
				wantKind:    "allow_scope_override_relaxed",
			},
			{
				name:        "allow_environmental_skip_relaxed",
				base:        base,
				head:        &receipt.RequiredManifest{Schema: receipt.ManifestSchemaVersion, Policy: base.Policy, Pack: model.PackPQC, RequiredChecks: base.RequiredChecks, RequiredObligations: base.RequiredObligations, ProtectedSpecPaths: base.ProtectedSpecPaths, AllowEnvironmentalSkip: true},
				basePresent: true,
				headPresent: true,
				wantKind:    "allow_environmental_skip_relaxed",
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				v := receipt.CompareRequiredManifests(tc.base, tc.head, tc.basePresent, tc.headPresent, tc.parseErr)
				if len(v) == 0 {
					t.Fatalf("expected violation %q, got none", tc.wantKind)
				}
				found := false
				for _, item := range v {
					if item.Kind == tc.wantKind {
						found = true
						break
					}
				}
				if !found {
					t.Errorf("violations %+v missing kind %q", v, tc.wantKind)
				}
			})
		}
	})
}

func TestCompareFormalObligationsTSV(t *testing.T) {
	t.Parallel()

	baseTSV := strings.Join([]string{
		"id\tkind\texpected\towner_source\towner_test",
		"ctx_1\tcontext\tsat\tinternal/policy/policy.go\tinternal/policy/policy_test.go",
		"proof_1a\tproperty\tunsat\tinternal/policy/policy.go\tinternal/policy/policy_test.go",
		"proof_1a_excl\texclusion\tunsat\tinternal/policy/policy.go\tinternal/policy/policy_test.go",
	}, "\n") + "\n"

	t.Run("allows unchanged additions and monotonic strengthening", func(t *testing.T) {
		t.Parallel()
		headAdded := baseTSV + "proof_8b\tproperty\tunsat\tinternal/receipt/verify.go\tinternal/receipt/receipt_test.go\n"
		if v := receipt.CompareFormalObligationsTSV([]byte(baseTSV), []byte(headAdded), true, true); len(v) != 0 {
			t.Errorf("adding new obligation flagged unexpected violations: %+v", v)
		}

		// Strengthening context/sat -> property/unsat and property -> exclusion is allowed.
		headStrengthened := strings.Replace(baseTSV, "ctx_1\tcontext\tsat", "ctx_1\tproperty\tunsat", 1)
		headStrengthened = strings.Replace(headStrengthened, "proof_1a\tproperty\tunsat", "proof_1a\texclusion\tunsat", 1)
		if v := receipt.CompareFormalObligationsTSV([]byte(baseTSV), []byte(headStrengthened), true, true); len(v) != 0 {
			t.Errorf("strengthening obligations flagged unexpected violations: %+v", v)
		}

		// Clean CRLF line endings are allowed.
		crlfHead := strings.ReplaceAll(baseTSV, "\n", "\r\n")
		if v := receipt.CompareFormalObligationsTSV([]byte(baseTSV), []byte(crlfHead), true, true); len(v) != 0 {
			t.Errorf("CRLF obligations TSV flagged unexpected violations: %+v", v)
		}

		// Adding inventory from scratch when base had none is allowed.
		if v := receipt.CompareFormalObligationsTSV(nil, []byte(baseTSV), false, true); len(v) != 0 {
			t.Errorf("introducing valid TSV flagged unexpected violations: %+v", v)
		}
	})

	t.Run("flags deletion malformed rows obligation removal and weakening", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name        string
			base        string
			head        string
			basePresent bool
			headPresent bool
			wantKind    string
		}{
			{
				name:        "tsv_deleted",
				base:        baseTSV,
				basePresent: true,
				headPresent: false,
				wantKind:    "formal_obligations_deleted",
			},
			{
				name:        "obligation_deleted",
				base:        baseTSV,
				head:        "id\tkind\texpected\towner_source\towner_test\nctx_1\tcontext\tsat\ta.go\ta_test.go\nproof_1a_excl\texclusion\tunsat\ta.go\ta_test.go\n",
				basePresent: true,
				headPresent: true,
				wantKind:    "obligation_deleted",
			},
			{
				name:        "property_weakened_to_context",
				base:        baseTSV,
				head:        strings.Replace(baseTSV, "proof_1a\tproperty\tunsat", "proof_1a\tcontext\tsat", 1),
				basePresent: true,
				headPresent: true,
				wantKind:    "obligation_kind_weakened",
			},
			{
				name:        "exclusion_weakened_to_context",
				base:        baseTSV,
				head:        strings.Replace(baseTSV, "proof_1a_excl\texclusion\tunsat", "proof_1a_excl\tcontext\tsat", 1),
				basePresent: true,
				headPresent: true,
				wantKind:    "obligation_kind_weakened",
			},
			{
				name:        "exclusion_weakened_to_property",
				base:        baseTSV,
				head:        strings.Replace(baseTSV, "proof_1a_excl\texclusion\tunsat", "proof_1a_excl\tproperty\tunsat", 1),
				basePresent: true,
				headPresent: true,
				wantKind:    "obligation_kind_weakened",
			},
			{
				name:        "bare_cr_inside_head_field",
				base:        baseTSV,
				head:        strings.Replace(baseTSV, "policy_test.go", "policy\r_test.go", 1),
				basePresent: true,
				headPresent: true,
				wantKind:    "formal_obligations_invalid",
			},
			{
				name:        "corrupt_base_nul_byte_fails_closed",
				base:        baseTSV + "\x00",
				head:        "id\tkind\texpected\towner_source\towner_test\n",
				basePresent: true,
				headPresent: true,
				wantKind:    "obligations_base_invalid",
			},
			{
				name:        "corrupt_base_malformed_row_fails_closed",
				base:        "id\tkind\texpected\towner_source\towner_test\nbroken_row\n",
				head:        "id\tkind\texpected\towner_source\towner_test\n",
				basePresent: true,
				headPresent: true,
				wantKind:    "obligations_base_invalid",
			},
			{
				name:        "corrupt_base_bare_cr_fails_closed",
				base:        strings.Replace(baseTSV, "policy.go", "policy\r.go", 1),
				head:        baseTSV,
				basePresent: true,
				headPresent: true,
				wantKind:    "obligations_base_invalid",
			},
			{
				name:        "expected_weakened_unsat_to_sat",
				base:        baseTSV,
				head:        strings.Replace(baseTSV, "proof_1a\tproperty\tunsat", "proof_1a\tproperty\tsat", 1),
				basePresent: true,
				headPresent: true,
				wantKind:    "obligation_expected_weakened",
			},
			{
				name:        "malformed_column_count",
				base:        baseTSV,
				head:        "id\tkind\texpected\towner_source\towner_test\nproof_1a\tproperty\tunsat\ta.go\n",
				basePresent: true,
				headPresent: true,
				wantKind:    "formal_obligations_invalid",
			},
			{
				name:        "empty_field",
				base:        baseTSV,
				head:        "id\tkind\texpected\towner_source\towner_test\nproof_1a\tproperty\tunsat\t\ta_test.go\n",
				basePresent: true,
				headPresent: true,
				wantKind:    "formal_obligations_invalid",
			},
			{
				name:        "duplicate_id",
				base:        baseTSV,
				head:        baseTSV + "proof_1a\tproperty\tunsat\ta.go\ta_test.go\n",
				basePresent: true,
				headPresent: true,
				wantKind:    "formal_obligations_invalid",
			},
			{
				name:        "bad_kind",
				base:        baseTSV,
				head:        strings.Replace(baseTSV, "proof_1a\tproperty\tunsat", "proof_1a\taxiom\tunsat", 1),
				basePresent: true,
				headPresent: true,
				wantKind:    "formal_obligations_invalid",
			},
			{
				name:        "bad_expected",
				base:        baseTSV,
				head:        strings.Replace(baseTSV, "proof_1a\tproperty\tunsat", "proof_1a\tproperty\tunknown", 1),
				basePresent: true,
				headPresent: true,
				wantKind:    "formal_obligations_invalid",
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				v := receipt.CompareFormalObligationsTSV([]byte(tc.base), []byte(tc.head), tc.basePresent, tc.headPresent)
				if len(v) == 0 {
					t.Fatalf("expected violation %q, got none", tc.wantKind)
				}
				found := false
				for _, item := range v {
					if item.Kind == tc.wantKind {
						found = true
						break
					}
				}
				if !found {
					t.Errorf("violations %+v missing kind %q", v, tc.wantKind)
				}
			})
		}
	})
}

func TestCheckProtectedSpecPaths(t *testing.T) {
	t.Parallel()

	manifest := &receipt.RequiredManifest{
		Schema: receipt.ManifestSchemaVersion,
		ProtectedSpecPaths: []string{
			"formal/*.smt2",
			"formal/obligations.tsv",
			".latis/*.json",
			"scripts/verify-formal",
		},
	}

	changed := []string{
		"./formal/policy_invariants.smt2",
		"/formal/extra_invariants.smt2",
		`scripts\verify-formal`,
		".latis/required-checks.json",
		"formal/obligations.tsv",
		"internal/policy/policy.go",
	}

	violations := receipt.CheckProtectedSpecPaths(manifest, changed)
	if len(violations) != 3 {
		t.Fatalf("expected 3 protected spec violations, got %d: %+v", len(violations), violations)
	}
	gotPaths := []string{violations[0].Path, violations[1].Path, violations[2].Path}
	wantPaths := []string{"formal/policy_invariants.smt2", "formal/extra_invariants.smt2", "scripts/verify-formal"}
	if !slices.Equal(gotPaths, wantPaths) {
		t.Fatalf("violation paths = %v, want %v", gotPaths, wantPaths)
	}

	// Directory entries ("formal" and "formal/") match nested files without false-matching sibling prefixes.
	dirManifest := &receipt.RequiredManifest{
		Schema:             receipt.ManifestSchemaVersion,
		ProtectedSpecPaths: []string{"formal/", "specs"},
	}
	dirChanged := []string{
		"formal/policy_invariants.smt2",
		"formal/sub/nested.smt2",
		"formal/obligations.tsv",
		"formal_other/policy.smt2",
		"specs/rules.json",
		"specs_backup/rules.json",
	}
	dirViolations := receipt.CheckProtectedSpecPaths(dirManifest, dirChanged)
	gotDirPaths := make([]string, 0, len(dirViolations))
	for _, v := range dirViolations {
		gotDirPaths = append(gotDirPaths, v.Path)
	}
	wantDirPaths := []string{"formal/policy_invariants.smt2", "formal/sub/nested.smt2", "specs/rules.json"}
	if !slices.Equal(gotDirPaths, wantDirPaths) {
		t.Fatalf("directory prefix violation paths = %v, want %v", gotDirPaths, wantDirPaths)
	}

	if v := receipt.CheckProtectedSpecPaths(nil, changed); len(v) != 0 {
		t.Errorf("nil manifest unexpectedly returned violations: %+v", v)
	}
}

func TestEvaluateScopeCompleteness(t *testing.T) {
	t.Parallel()

	t.Run("accepts complete core checks and satisfied manifest constraints", func(t *testing.T) {
		t.Parallel()
		r := makeValidSealedReceipt(t)
		manifest := &receipt.RequiredManifest{
			Schema:              receipt.ManifestSchemaVersion,
			Policy:              "nist-2030",
			Pack:                model.PackPQC,
			RequiredChecks:      []string{"latis-diff"},
			RequiredObligations: []string{"proof_1a"},
		}
		status, reasons := receipt.EvaluateScopeCompleteness(r, manifest)
		if status != receipt.ScopeComplete || len(reasons) != 0 {
			t.Fatalf("EvaluateScopeCompleteness = (%q, %v), want complete", status, reasons)
		}
	})

	t.Run("detects missing core check for every default core check", func(t *testing.T) {
		t.Parallel()
		for _, missing := range receipt.DefaultCoreChecks() {
			t.Run("missing_"+missing, func(t *testing.T) {
				t.Parallel()
				r := makeValidSealedReceipt(t)
				filtered := make([]receipt.CheckEntry, 0, len(r.Checks)-1)
				for _, chk := range r.Checks {
					if chk.Name != missing {
						filtered = append(filtered, chk)
					}
				}
				r.Checks = filtered
				status, reasons := receipt.EvaluateScopeCompleteness(r, nil)
				if status != receipt.ScopeNarrowed || len(reasons) == 0 {
					t.Errorf("missing core check %q: got (%q, %v), want narrowed", missing, status, reasons)
				}
			})
		}
	})

	t.Run("flags narrowed scope missing manifest requirements and respects allow_scope_override", func(t *testing.T) {
		t.Parallel()

		baseManifest := &receipt.RequiredManifest{
			Schema:              receipt.ManifestSchemaVersion,
			Policy:              "nist-2030",
			Pack:                model.PackPQC,
			RequiredChecks:      []string{"latis-diff", "build-test"},
			RequiredObligations: []string{"proof_1a"},
		}

		// Missing manifest required check.
		rMissingCheck := makeValidSealedReceipt(t)
		if status, _ := receipt.EvaluateScopeCompleteness(rMissingCheck, baseManifest); status != receipt.ScopeManifestUnmet {
			t.Errorf("missing manifest required check: got %q, want manifest_unmet", status)
		}

		// Unsatisfied manifest required check.
		rFailedCheck := makeValidSealedReceipt(t)
		rFailedCheck.Checks = append(rFailedCheck.Checks, receipt.CheckEntry{
			Name:           "build-test",
			Passed:         false,
			Outcome:        model.OutcomeUnknown,
			ReasonCode:     model.ReasonExecDisabled,
			EvidenceMethod: model.MethodWorkingDirCommand,
		})
		if status, _ := receipt.EvaluateScopeCompleteness(rFailedCheck, baseManifest); status != receipt.ScopeManifestUnmet {
			t.Errorf("unsatisfied manifest required check: got %q, want manifest_unmet", status)
		}

		// Missing manifest required obligation.
		rMissingOb := makeValidSealedReceipt(t)
		rMissingOb.Obligations = nil
		obManifest := &receipt.RequiredManifest{
			Schema:              receipt.ManifestSchemaVersion,
			RequiredObligations: []string{"proof_1a"},
		}
		if status, _ := receipt.EvaluateScopeCompleteness(rMissingOb, obManifest); status != receipt.ScopeManifestUnmet {
			t.Errorf("missing required obligation: got %q, want manifest_unmet", status)
		}

		// Unsatisfied manifest required obligation (outcome, provenance, or incomplete coverage).
		rFailedOb := makeValidSealedReceipt(t)
		rFailedOb.Obligations[0].Outcome = model.OutcomeUnknown
		if status, _ := receipt.EvaluateScopeCompleteness(rFailedOb, obManifest); status != receipt.ScopeManifestUnmet {
			t.Errorf("unsatisfied required obligation: got %q, want manifest_unmet", status)
		}

		rAssertedOb := makeValidSealedReceipt(t)
		rAssertedOb.Obligations[0].ProvenanceClass = model.ProvenanceAsserted
		if status, _ := receipt.EvaluateScopeCompleteness(rAssertedOb, obManifest); status != receipt.ScopeManifestUnmet {
			t.Errorf("asserted provenance required obligation: got %q, want manifest_unmet", status)
		}

		rObservedOb := makeValidSealedReceipt(t)
		rObservedOb.Obligations[0].ProvenanceClass = model.ProvenanceObserved
		if status, _ := receipt.EvaluateScopeCompleteness(rObservedOb, obManifest); status != receipt.ScopeManifestUnmet {
			t.Errorf("observed provenance required obligation: got %q, want manifest_unmet", status)
		}

		rIncompleteCovOb := makeValidSealedReceipt(t)
		rIncompleteCovOb.Obligations[0].Coverage.CompleteForScope = false
		if status, _ := receipt.EvaluateScopeCompleteness(rIncompleteCovOb, obManifest); status != receipt.ScopeManifestUnmet {
			t.Errorf("incomplete coverage required obligation: got %q, want manifest_unmet", status)
		}

		// Empty manifest.Pack is unconstrained; non-empty manifest.Pack rejects empty/invalid receipt pack.
		rHardening := makeValidSealedReceipt(t)
		rHardening.Pack = model.PackHardening
		if status, reasons := receipt.EvaluateScopeCompleteness(rHardening, &receipt.RequiredManifest{Schema: receipt.ManifestSchemaVersion, Pack: ""}); status != receipt.ScopeComplete {
			t.Errorf("unconstrained manifest pack with hardening receipt: got (%q, %v), want complete", status, reasons)
		}
		rEmptyPack := makeValidSealedReceipt(t)
		rEmptyPack.Pack = ""
		if status, _ := receipt.EvaluateScopeCompleteness(rEmptyPack, &receipt.RequiredManifest{Schema: receipt.ManifestSchemaVersion, Pack: model.PackPQC}); status != receipt.ScopeManifestUnmet {
			t.Errorf("empty receipt pack against pqc manifest: got %q, want manifest_unmet", status)
		}

		// Policy mismatch and pack mismatch.
		rWrongPolicy := makeValidSealedReceipt(t)
		rWrongPolicy.Policy = "strict"
		if status, _ := receipt.EvaluateScopeCompleteness(rWrongPolicy, &receipt.RequiredManifest{Schema: receipt.ManifestSchemaVersion, Policy: "nist-2030"}); status != receipt.ScopeManifestUnmet {
			t.Errorf("policy mismatch: got %q, want manifest_unmet", status)
		}
		rWrongPack := makeValidSealedReceipt(t)
		rWrongPack.Pack = model.PackPQC
		if status, _ := receipt.EvaluateScopeCompleteness(rWrongPack, &receipt.RequiredManifest{Schema: receipt.ManifestSchemaVersion, Pack: model.PackAll}); status != receipt.ScopeManifestUnmet {
			t.Errorf("pack mismatch: got %q, want manifest_unmet", status)
		}

		// ScopeOverridden alone (with targets intact) returns ScopeOverridden unless AllowScopeOverride is true.
		rOverriddenFlag := makeValidSealedReceipt(t)
		rOverriddenFlag.ScopeOverridden = true
		if status, _ := receipt.EvaluateScopeCompleteness(rOverriddenFlag, nil); status != receipt.ScopeOverridden {
			t.Errorf("scope_overridden flag without allowance: got %q, want overridden", status)
		}

		// Missing ApprovedTarget alone (even with ScopeOverridden=false) is rejected unless AllowScopeOverride is true.
		rMissingTarget := makeValidSealedReceipt(t)
		rMissingTarget.ScopeOverridden = false
		rMissingTarget.TargetFiles = []string{"cmd/app.go"}
		if status, _ := receipt.EvaluateScopeCompleteness(rMissingTarget, nil); status != receipt.ScopeNarrowed {
			t.Errorf("missing approved target without allowance: got %q, want narrowed", status)
		}

		allowManifest := &receipt.RequiredManifest{
			Schema:             receipt.ManifestSchemaVersion,
			AllowScopeOverride: true,
		}
		if status, reasons := receipt.EvaluateScopeCompleteness(rOverriddenFlag, allowManifest); status != receipt.ScopeComplete {
			t.Errorf("scope_overridden with allow_scope_override: got (%q, %v), want complete", status, reasons)
		}
		if status, reasons := receipt.EvaluateScopeCompleteness(rMissingTarget, allowManifest); status != receipt.ScopeComplete {
			t.Errorf("missing approved target with allow_scope_override: got (%q, %v), want complete", status, reasons)
		}

		// Nil receipt returns ScopeNotChecked.
		if status, _ := receipt.EvaluateScopeCompleteness(nil, nil); status != receipt.ScopeNotChecked {
			t.Errorf("nil receipt: got %q, want not_checked", status)
		}
	})
}

func TestEvaluateAcceptance(t *testing.T) {
	t.Parallel()

	t.Run("accepts only when all independent verification guards pass", func(t *testing.T) {
		t.Parallel()
		acceptCases := []struct {
			name   string
			adjust func(in *receipt.AcceptanceInput)
		}{
			{
				name:   "matched_replay",
				adjust: func(*receipt.AcceptanceInput) {},
			},
			{
				name: "git_binding_not_checked_with_matched_replay",
				adjust: func(in *receipt.AcceptanceInput) {
					in.GitBinding = receipt.GitBindingNotChecked
				},
			},
			{
				name: "trusted_producer_without_replay",
				adjust: func(in *receipt.AcceptanceInput) {
					in.Replay = receipt.ReplayNotPerformed
					in.DeterministicReplayMatched = false
					in.Receipt.Signature = &receipt.SignatureEntry{}
					in.TrustedProducer = receipt.ProducerVerified
				},
			},
			{
				name: "environmental_skip_allowed_with_deterministic_replay",
				adjust: func(in *receipt.AcceptanceInput) {
					in.Replay = receipt.ReplayEnvironmentalSkipped
					in.AllowEnvironmentalSkip = true
					in.DeterministicReplayMatched = true
					in.TrustedProducer = receipt.ProducerNotEstablished
				},
			},
			{
				name: "non_authoritative_confirmed_challenger",
				adjust: func(in *receipt.AcceptanceInput) {
					in.Receipt.Challenger = &receipt.ChallengerEntry{
						Authoritative: false,
						Runner:        "claude",
						Verdict:       "confirmed",
					}
				},
			},
		}

		for _, tc := range acceptCases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				in := makePassingAcceptanceInput(t)
				tc.adjust(&in)
				res := receipt.EvaluateAcceptance(in)
				if !res.ChangeAccepted {
					t.Errorf("EvaluateAcceptance(%s) rejected with reasons: %v", tc.name, res.Reasons)
				}
			})
		}
	})

	t.Run("rejects when any single acceptance guard fails", func(t *testing.T) {
		t.Parallel()
		rejectCases := []struct {
			name   string
			adjust func(in *receipt.AcceptanceInput)
		}{
			{
				name:   "nil_receipt",
				adjust: func(in *receipt.AcceptanceInput) { in.Receipt = nil },
			},
			{
				name:   "integrity_invalid",
				adjust: func(in *receipt.AcceptanceInput) { in.Integrity = receipt.IntegrityInvalid },
			},
			{
				name:   "provenance_asserted",
				adjust: func(in *receipt.AcceptanceInput) { in.Receipt.ProvenanceClass = model.ProvenanceAsserted },
			},
			{
				name:   "provenance_observed",
				adjust: func(in *receipt.AcceptanceInput) { in.Receipt.ProvenanceClass = model.ProvenanceObserved },
			},
			{
				name:   "verdict_failed",
				adjust: func(in *receipt.AcceptanceInput) { in.Receipt.Verdict = model.VerifyVerdictFailed },
			},
			{
				name:   "verdict_review_required",
				adjust: func(in *receipt.AcceptanceInput) { in.Receipt.Verdict = model.VerifyVerdictReviewRequired },
			},
			{
				name:   "check_not_passed",
				adjust: func(in *receipt.AcceptanceInput) { in.Receipt.Checks[0].Passed = false },
			},
			{
				name:   "check_outcome_unknown",
				adjust: func(in *receipt.AcceptanceInput) { in.Receipt.Checks[0].Outcome = model.OutcomeUnknown },
			},
			{
				name:   "obligation_outcome_unknown",
				adjust: func(in *receipt.AcceptanceInput) { in.Receipt.Obligations[0].Outcome = model.OutcomeUnknown },
			},
			{
				name: "obligation_provenance_asserted",
				adjust: func(in *receipt.AcceptanceInput) {
					in.Receipt.Obligations[0].ProvenanceClass = model.ProvenanceAsserted
				},
			},
			{
				name: "obligation_provenance_observed",
				adjust: func(in *receipt.AcceptanceInput) {
					in.Receipt.Obligations[0].ProvenanceClass = model.ProvenanceObserved
				},
			},
			{
				name:   "obligation_coverage_incomplete",
				adjust: func(in *receipt.AcceptanceInput) { in.Receipt.Obligations[0].Coverage.CompleteForScope = false },
			},
			{
				name: "challenger_authoritative",
				adjust: func(in *receipt.AcceptanceInput) {
					in.Receipt.Challenger = &receipt.ChallengerEntry{Authoritative: true, Verdict: "confirmed"}
				},
			},
			{
				name: "challenger_rejected",
				adjust: func(in *receipt.AcceptanceInput) {
					in.Receipt.Challenger = &receipt.ChallengerEntry{Authoritative: false, Verdict: "rejected"}
				},
			},
			{
				name:   "git_binding_invalid",
				adjust: func(in *receipt.AcceptanceInput) { in.GitBinding = receipt.GitBindingInvalid },
			},
			{
				name: "trusted_producer_without_git_binding",
				adjust: func(in *receipt.AcceptanceInput) {
					in.Receipt.Signature = &receipt.SignatureEntry{}
					in.TrustedProducer = receipt.ProducerVerified
					in.GitBinding = receipt.GitBindingNotChecked
					in.Replay = receipt.ReplayNotPerformed
				},
			},
			{
				name: "matched_replay_with_rejected_signature",
				adjust: func(in *receipt.AcceptanceInput) {
					in.Receipt.Signature = &receipt.SignatureEntry{}
				},
			},
			{
				name: "matched_replay_without_required_signature",
				adjust: func(in *receipt.AcceptanceInput) {
					in.RequireSignature = true
				},
			},
			{
				name:   "scope_narrowed",
				adjust: func(in *receipt.AcceptanceInput) { in.ScopeCompleteness = receipt.ScopeNarrowed },
			},
			{
				name:   "scope_overridden",
				adjust: func(in *receipt.AcceptanceInput) { in.ScopeCompleteness = receipt.ScopeOverridden },
			},
			{
				name:   "scope_manifest_unmet",
				adjust: func(in *receipt.AcceptanceInput) { in.ScopeCompleteness = receipt.ScopeManifestUnmet },
			},
			{
				name:   "scope_not_checked",
				adjust: func(in *receipt.AcceptanceInput) { in.ScopeCompleteness = receipt.ScopeNotChecked },
			},
			{
				name: "spec_drift_present",
				adjust: func(in *receipt.AcceptanceInput) {
					in.SpecDrift = []receipt.SpecDriftViolation{{Kind: "obligation_deleted", ID: "proof_1a", Detail: "deleted"}}
				},
			},
			{
				name: "self_hashed_unreplayed_unsigned",
				adjust: func(in *receipt.AcceptanceInput) {
					in.Replay = receipt.ReplayNotPerformed
					in.DeterministicReplayMatched = false
					in.TrustedProducer = receipt.ProducerNotEstablished
				},
			},
			{
				name: "replay_mismatch_unsigned",
				adjust: func(in *receipt.AcceptanceInput) {
					in.Replay = receipt.ReplayMismatch
					in.DeterministicReplayMatched = false
					in.TrustedProducer = receipt.ProducerNotEstablished
				},
			},
			{
				name: "replay_mismatch_even_with_verified_producer",
				adjust: func(in *receipt.AcceptanceInput) {
					in.Replay = receipt.ReplayMismatch
					in.DeterministicReplayMatched = false
					in.Receipt.Signature = &receipt.SignatureEntry{}
					in.TrustedProducer = receipt.ProducerVerified
				},
			},
			{
				name: "environmental_skip_disallowed",
				adjust: func(in *receipt.AcceptanceInput) {
					in.Replay = receipt.ReplayEnvironmentalSkipped
					in.AllowEnvironmentalSkip = false
					in.DeterministicReplayMatched = true
					in.TrustedProducer = receipt.ProducerNotEstablished
				},
			},
			{
				name: "environmental_skip_without_deterministic_replay",
				adjust: func(in *receipt.AcceptanceInput) {
					in.Replay = receipt.ReplayEnvironmentalSkipped
					in.AllowEnvironmentalSkip = true
					in.DeterministicReplayMatched = false
					in.TrustedProducer = receipt.ProducerNotEstablished
				},
			},
		}

		for _, tc := range rejectCases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				in := makePassingAcceptanceInput(t)
				tc.adjust(&in)
				res := receipt.EvaluateAcceptance(in)
				if res.ChangeAccepted {
					t.Errorf("EvaluateAcceptance(%s) unexpectedly accepted change", tc.name)
				}
				if len(res.Reasons) == 0 {
					t.Errorf("EvaluateAcceptance(%s) rejected without reasons", tc.name)
				}
			})
		}
	})
}

func TestRenderVerifyText(t *testing.T) {
	t.Parallel()

	accepted := &receipt.VerifyResult{
		Integrity:         receipt.IntegrityValid,
		GitBinding:        receipt.GitBindingValid,
		Replay:            receipt.ReplayMatched,
		ScopeCompleteness: receipt.ScopeComplete,
		TrustedProducer:   receipt.ProducerNotEstablished,
		ChangeAccepted:    true,
	}
	gotAccepted := receipt.RenderVerifyText(accepted)
	wantAccepted := strings.Join([]string{
		"Change accepted:    yes",
		"Integrity:          valid",
		"Git binding:        valid",
		"Replay:             matched",
		"Scope completeness: complete",
		"Trusted producer:   not_established",
	}, "\n") + "\n"
	if gotAccepted != wantAccepted {
		t.Fatalf("RenderVerifyText(accepted):\n%s\nwant:\n%s", gotAccepted, wantAccepted)
	}

	rejected := &receipt.VerifyResult{
		Integrity:         receipt.IntegrityInvalid,
		GitBinding:        receipt.GitBindingInvalid,
		Replay:            receipt.ReplayNotPerformed,
		ScopeCompleteness: receipt.ScopeNarrowed,
		TrustedProducer:   receipt.ProducerNotEstablished,
		ChangeAccepted:    false,
		FreshnessWarning:  "receipt older than 30 days",
		SpecDrift: []receipt.SpecDriftViolation{
			{Kind: "obligation_deleted", Path: receipt.DefaultFormalObligationsRelPath, ID: "proof_1a", Detail: "formal obligation removed"},
		},
		Reasons: []string{"receipt_id mismatch"},
	}
	gotRejected := receipt.RenderVerifyText(rejected)
	if !strings.HasPrefix(gotRejected, "Change accepted:    no\nLimiting reason:    receipt_id mismatch\n") {
		t.Errorf("RenderVerifyText(rejected) must lead with Change accepted and Limiting reason, got:\n%s", gotRejected)
	}
	for _, want := range []string{
		"Change accepted:    no\n",
		"Limiting reason:    receipt_id mismatch\n",
		"Integrity:          invalid\n",
		"Git binding:        invalid\n",
		"Replay:             not_performed\n",
		"Scope completeness: narrowed\n",
		"Trusted producer:   not_established\n",
		"Freshness warning:  receipt older than 30 days\n",
		"Spec drift:\n",
		"obligation_deleted [formal/obligations.tsv proof_1a]: formal obligation removed\n",
	} {
		if !strings.Contains(gotRejected, want) {
			t.Errorf("RenderVerifyText(rejected) missing %q in:\n%s", want, gotRejected)
		}
	}
	if strings.Contains(gotRejected, "Reasons:\n") {
		t.Errorf("RenderVerifyText(rejected) should not duplicate single-entry Limiting reason in Reasons:\n%s", gotRejected)
	}

	multiReason := &receipt.VerifyResult{
		ReceiptID:         "sha256:" + strings.Repeat("1", 64),
		StepID:            "w1-agent-sec",
		Policy:            "nsa-hybrid-2026",
		Pack:              model.PackAgentSec,
		BaseSHA:           strings.Repeat("a", 40),
		HeadCommitSHA:     strings.Repeat("b", 40),
		HeadTreeSHA:       strings.Repeat("c", 40),
		CurrentHeadSHA:    strings.Repeat("d", 40),
		Integrity:         receipt.IntegrityValid,
		GitBinding:        receipt.GitBindingValid,
		Replay:            receipt.ReplayEnvironmentalSkipped,
		ScopeCompleteness: receipt.ScopeComplete,
		TrustedProducer:   receipt.ProducerNotEstablished,
		ChangeAccepted:    false,
		SkippedChecks:     []string{"latis-verify-sshd"},
		Obligations: []receipt.ObligationSummary{
			{
				ID:           "agent.policy.non_expansion",
				Outcome:      model.OutcomeProven,
				EvidenceKind: model.EvidenceReplayableObligation,
				Enforcement:  "evaluated",
			},
		},
		Reasons: []string{"independent replay or verified trusted producer is required for acceptance", "environmental checks skipped", "environmental checks skipped"},
	}
	gotMulti := receipt.RenderVerifyText(multiReason)
	for _, want := range []string{
		"Receipt ID:         sha256:" + strings.Repeat("1", 64) + "\n",
		"Step:               w1-agent-sec\n",
		"Policy / Pack:      nsa-hybrid-2026 / agent-sec\n",
		"Base SHA:           " + strings.Repeat("a", 40) + "\n",
		"Head commit SHA:    " + strings.Repeat("b", 40) + "\n",
		"Head tree SHA:      " + strings.Repeat("c", 40) + "\n",
		"Current HEAD SHA:   " + strings.Repeat("d", 40) + " (differs from receipt commit " + strings.Repeat("b", 12) + "; verification covers the receipt commit, not current checkout)\n",
		"Obligations:\n",
		"  - agent.policy.non_expansion: proven (replayable_obligation) [enforcement: evaluated]\n",
		"Skipped checks:     latis-verify-sshd\n",
		"Reasons:\n",
		"  - environmental checks skipped\n",
		"Next:               re-run with --allow-exec in an authorized environment to replay skipped environmental check(s): latis-verify-sshd\n",
	} {
		if !strings.Contains(gotMulti, want) {
			t.Errorf("RenderVerifyText(multiReason) missing %q in:\n%s", want, gotMulti)
		}
	}
	if strings.Count(gotMulti, "  - environmental checks skipped\n") != 1 {
		t.Errorf("RenderVerifyText(multiReason) did not deduplicate repeated reasons:\n%s", gotMulti)
	}

	passiveUnreplayed := &receipt.VerifyResult{
		Integrity:         receipt.IntegrityValid,
		GitBinding:        receipt.GitBindingValid,
		Replay:            receipt.ReplayNotPerformed,
		ScopeCompleteness: receipt.ScopeComplete,
		TrustedProducer:   receipt.ProducerNotEstablished,
		ChangeAccepted:    false,
	}
	gotPassive := receipt.RenderVerifyText(passiveUnreplayed)
	if !strings.HasPrefix(gotPassive, "Change accepted:    no\nLimiting reason:    replay not_performed\n") {
		t.Errorf("RenderVerifyText(passiveUnreplayed) should derive limiting reason from failing axis, got:\n%s", gotPassive)
	}
	if !strings.Contains(gotPassive, "Next:               re-run with --repo <dir> --replay --require-verified to independently verify this receipt\n") {
		t.Errorf("RenderVerifyText(passiveUnreplayed) missing replay Next hint:\n%s", gotPassive)
	}

	if gotNil := receipt.RenderVerifyText(nil); !strings.HasPrefix(gotNil, "Change accepted:    no\n") {
		t.Errorf("RenderVerifyText(nil) unexpected output:\n%s", gotNil)
	}

	// Regression: an informational replay skip note in Reasons[0] must NOT mask the
	// actual acceptance-blocking failure (e.g. rejected challenger verdict).
	chRec := makeValidSealedReceipt(t)
	chRec.Challenger = &receipt.ChallengerEntry{
		Verdict: "rejected",
	}
	chEval := receipt.EvaluateAcceptance(receipt.AcceptanceInput{
		Receipt:                    chRec,
		Integrity:                  receipt.IntegrityValid,
		GitBinding:                 receipt.GitBindingValid,
		Replay:                     receipt.ReplayEnvironmentalSkipped,
		DeterministicReplayMatched: true,
		AllowEnvironmentalSkip:     true,
		ScopeCompleteness:          receipt.ScopeComplete,
		TrustedProducer:            receipt.ProducerNotEstablished,
		Reasons:                    []string{"challenger review check is not re-executed during replay"},
	})
	if chEval.ChangeAccepted {
		t.Fatalf("expected rejected challenger to fail acceptance")
	}
	gotCh := receipt.RenderVerifyText(&chEval)
	wantChPrefix := "Change accepted:    no\nLimiting reason:    challenger verdict is \"rejected\", not confirmed\n"
	if !strings.HasPrefix(gotCh, wantChPrefix) {
		t.Fatalf("RenderVerifyText promoted informational skip over acceptance failure:\ngot:\n%s\nwant prefix:\n%s", gotCh, wantChPrefix)
	}
}

func TestRenderVerifyTextTrustedProducerWithoutReplay(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		verdict model.VerifyVerdict
		scope   receipt.ScopeStatus
		binding receipt.GitBindingStatus
		want    string
	}{
		{model.VerifyVerdictFailed, receipt.ScopeComplete, receipt.GitBindingValid, `receipt verdict is "failed"`},
		{model.VerifyVerdictPassed, receipt.ScopeManifestUnmet, receipt.GitBindingValid, `scope completeness is "manifest_unmet"`},
		{model.VerifyVerdictPassed, receipt.ScopeComplete, receipt.GitBindingNotChecked, "re-run with --repo <dir>"},
	} {
		in := makePassingAcceptanceInput(t)
		in.Receipt.Verdict = tc.verdict
		in.ScopeCompleteness = tc.scope
		in.GitBinding = tc.binding
		result := signedComplianceResult(t, in)
		got := receipt.RenderVerifyText(&result)
		if !strings.Contains(got, tc.want) || strings.Contains(got, "--replay") {
			t.Errorf("expected %q without a replay hint, got:\n%s", tc.want, got)
		}
	}
}

func TestRenderVerifyTextUnsignedFailedVerdictOmitsReplayHint(t *testing.T) {
	t.Parallel()

	for _, verdict := range []model.VerifyVerdict{
		model.VerifyVerdictFailed,
		model.VerifyVerdictReviewRequired,
	} {
		t.Run("unsigned_"+string(verdict), func(t *testing.T) {
			t.Parallel()
			r := makeValidSealedReceipt(t)
			r.Verdict = verdict
			if err := receipt.NormalizeAndSeal(r); err != nil {
				t.Fatalf("NormalizeAndSeal: %v", err)
			}
			eval := receipt.EvaluateAcceptance(receipt.AcceptanceInput{
				Receipt:           r,
				Integrity:         receipt.IntegrityValid,
				GitBinding:        receipt.GitBindingValid,
				Replay:            receipt.ReplayNotPerformed,
				ScopeCompleteness: receipt.ScopeComplete,
				TrustedProducer:   receipt.ProducerNotEstablished,
			})
			got := receipt.RenderVerifyText(&eval)
			if strings.Contains(got, "--replay") {
				t.Errorf("unsigned receipt with recorded verdict %q must not suggest --replay:\n%s", verdict, got)
			}
			if !strings.Contains(got, `receipt verdict is "`+string(verdict)+`"`) {
				t.Errorf("expected recorded verdict reason in output:\n%s", got)
			}
		})
	}

	t.Run("unsigned_passed_still_suggests_replay", func(t *testing.T) {
		t.Parallel()
		r := makeValidSealedReceipt(t)
		eval := receipt.EvaluateAcceptance(receipt.AcceptanceInput{
			Receipt:           r,
			Integrity:         receipt.IntegrityValid,
			GitBinding:        receipt.GitBindingValid,
			Replay:            receipt.ReplayNotPerformed,
			ScopeCompleteness: receipt.ScopeComplete,
			TrustedProducer:   receipt.ProducerNotEstablished,
		})
		got := receipt.RenderVerifyText(&eval)
		if !strings.Contains(got, "Next:               re-run with --repo <dir> --replay --require-verified to independently verify this receipt\n") {
			t.Errorf("unsigned passed receipt should still suggest --replay:\n%s", got)
		}
	})

	t.Run("nil_receipt_failed_verdict_omits_replay", func(t *testing.T) {
		t.Parallel()
		res := &receipt.VerifyResult{
			Verdict:           model.VerifyVerdictFailed,
			Integrity:         receipt.IntegrityValid,
			GitBinding:        receipt.GitBindingValid,
			Replay:            receipt.ReplayNotPerformed,
			ScopeCompleteness: receipt.ScopeComplete,
			TrustedProducer:   receipt.ProducerNotEstablished,
			ChangeAccepted:    false,
			Reasons:           []string{`receipt verdict is "failed"`},
		}
		got := receipt.RenderVerifyText(res)
		if strings.Contains(got, "--replay") {
			t.Errorf("failed verdict VerifyResult must not suggest --replay:\n%s", got)
		}
	})
}

func TestRenderVerifyTextEscapesANSIAndNewlines(t *testing.T) {
	t.Parallel()
	res := &receipt.VerifyResult{
		Integrity:         receipt.IntegrityInvalid,
		GitBinding:        receipt.GitBindingInvalid,
		Replay:            receipt.ReplayMismatch,
		ScopeCompleteness: receipt.ScopeNarrowed,
		TrustedProducer:   receipt.ProducerNotEstablished,
		ChangeAccepted:    false,
		FreshnessWarning:  "stale\x1b[2J\nChange accepted:    yes",
		SpecDrift: []receipt.SpecDriftViolation{
			{
				Kind:   "obligation_deleted\x1b[31m",
				Path:   "formal/\x1b[2Jobligations.tsv",
				ID:     "proof_\x1b[32m1a",
				Detail: "removed\x1b[31m\nChange accepted:    yes",
			},
		},
		Reasons: []string{"bad digest\x1b[2J\x1b[H\nChange accepted:    yes"},
	}

	got := receipt.RenderVerifyText(res)
	if strings.ContainsRune(got, '\x1b') {
		t.Fatalf("RenderVerifyText emitted raw ESC byte:\n%s", got)
	}
	if strings.Contains(got, "\nChange accepted:    yes") {
		t.Fatalf("RenderVerifyText allowed injected newline spoofing header:\n%s", got)
	}
	for _, want := range []string{
		`Limiting reason:    bad digest\x1b[2J\x1b[H\nChange accepted:    yes`,
		`Freshness warning:  stale\x1b[2J\nChange accepted:    yes`,
		`formal/\x1b[2Jobligations.tsv`,
		`removed\x1b[31m\nChange accepted:    yes`,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("RenderVerifyText missing escaped sequence %q:\n%s", want, got)
		}
	}
}

func TestEvaluateScopeCompletenessDisambiguatedMultiCommandChecks(t *testing.T) {
	t.Parallel()

	manifest := &receipt.RequiredManifest{
		Schema:         receipt.ManifestSchemaVersion,
		RequiredChecks: []string{"build-test"},
	}

	rPass := makeValidSealedReceipt(t)
	rPass.Checks = append(rPass.Checks,
		receipt.CheckEntry{
			Name:           "build-test:go build ./...",
			Passed:         true,
			Outcome:        model.OutcomePassed,
			EvidenceMethod: model.MethodWorkingDirCommand,
		},
		receipt.CheckEntry{
			Name:           "build-test:go test ./...",
			Passed:         true,
			Outcome:        model.OutcomePassed,
			EvidenceMethod: model.MethodWorkingDirCommand,
		},
	)
	if st, reasons := receipt.EvaluateScopeCompleteness(rPass, manifest); st != receipt.ScopeComplete || len(reasons) != 0 {
		t.Fatalf("expected ScopeComplete for satisfied disambiguated checks, got (%q, %v)", st, reasons)
	}

	rOneFailed := makeValidSealedReceipt(t)
	rOneFailed.Checks = append(rOneFailed.Checks,
		receipt.CheckEntry{
			Name:           "build-test:go build ./...",
			Passed:         true,
			Outcome:        model.OutcomePassed,
			EvidenceMethod: model.MethodWorkingDirCommand,
		},
		receipt.CheckEntry{
			Name:           "build-test:go test ./...",
			Passed:         false,
			Outcome:        model.OutcomeFailed,
			FailureCode:    model.FailureVerifyCmdFailed,
			EvidenceMethod: model.MethodWorkingDirCommand,
		},
	)
	if st, _ := receipt.EvaluateScopeCompleteness(rOneFailed, manifest); st != receipt.ScopeManifestUnmet {
		t.Fatalf("expected ScopeManifestUnmet when one disambiguated check fails, got %q", st)
	}

	rMissing := makeValidSealedReceipt(t)
	if st, _ := receipt.EvaluateScopeCompleteness(rMissing, manifest); st != receipt.ScopeManifestUnmet {
		t.Fatalf("expected ScopeManifestUnmet when no build-test check exists, got %q", st)
	}
}

func TestProofConfigInvariantsAndBackwardsCompat(t *testing.T) {
	t.Parallel()

	t.Run("nil proof_config omits key and preserves v1 canonical JSON", func(t *testing.T) {
		t.Parallel()
		r := makeValidSealedReceipt(t)
		canonical, err := receipt.CanonicalJSON(r)
		if err != nil {
			t.Fatalf("CanonicalJSON: %v", err)
		}
		if strings.Contains(string(canonical), "proof_config") {
			t.Fatalf("expected proof_config omitted when nil, got %s", canonical)
		}
	})

	t.Run("normalizes and seals valid proof_config deterministically", func(t *testing.T) {
		t.Parallel()
		r1 := makeValidSealedReceipt(t)
		r1.ProofConfig = &receipt.ProofConfig{
			LRATCNFPath:             "proofs/php.cnf",
			LRATProofPath:           "proofs/php.lrat",
			LRATObligationID:        "sat.lrat.php.unsat",
			LeanDir:                 ".",
			LeanApprovedAxioms:      []string{"Quot.sound", "propext", "Classical.choice", "propext"},
			QuintDir:                "specs",
			QuintInvariants:         []string{"invB", "invA", "invB"},
			QuintMaxSteps:           10,
			QuintInductiveInvariant: "indInv",
			VerusDir:                "verus",
			VerusEntries:            []string{"src/main.rs", "src/lib.rs", "src/lib.rs"},
			KaniDir:                 "kani",
			KaniHarnesses:           []string{"check_b", "check_a", "check_a"},
			SSHDSemanticDiff:        true,
			SSHDConfigs:             []string{"ssh/b_sshd_config", "ssh/a_sshd_config", "ssh/a_sshd_config"},
			SSHDMatchContext:        "user=root,host=localhost,addr=127.0.0.1",
			SSHDStrictAlgSubset:     true,
		}
		if err := receipt.NormalizeAndSeal(r1); err != nil {
			t.Fatalf("NormalizeAndSeal r1: %v", err)
		}
		if !slices.Equal(r1.ProofConfig.LeanApprovedAxioms, []string{"Classical.choice", "Quot.sound", "propext"}) {
			t.Fatalf("LeanApprovedAxioms not normalized: %v", r1.ProofConfig.LeanApprovedAxioms)
		}
		if !slices.Equal(r1.ProofConfig.QuintInvariants, []string{"invA", "invB"}) {
			t.Fatalf("QuintInvariants not normalized: %v", r1.ProofConfig.QuintInvariants)
		}
		if !slices.Equal(r1.ProofConfig.VerusEntries, []string{"src/lib.rs", "src/main.rs"}) {
			t.Fatalf("VerusEntries not normalized: %v", r1.ProofConfig.VerusEntries)
		}
		if !slices.Equal(r1.ProofConfig.KaniHarnesses, []string{"check_a", "check_b"}) {
			t.Fatalf("KaniHarnesses not normalized: %v", r1.ProofConfig.KaniHarnesses)
		}
		if !slices.Equal(r1.ProofConfig.SSHDConfigs, []string{"ssh/a_sshd_config", "ssh/b_sshd_config"}) {
			t.Fatalf("SSHDConfigs not normalized: %v", r1.ProofConfig.SSHDConfigs)
		}

		encoded, err := json.Marshal(r1)
		if err != nil {
			t.Fatalf("json.Marshal: %v", err)
		}
		parsed, err := receipt.ParseReceipt(encoded)
		if err != nil {
			t.Fatalf("ParseReceipt: %v", err)
		}
		if st, reasons := receipt.VerifyIntegrity(parsed); st != receipt.IntegrityValid {
			t.Fatalf("VerifyIntegrity failed: %s (%v)", st, reasons)
		}

		// External LRAT paths are allowed when LRATExternal is true.
		rExt := makeValidSealedReceipt(t)
		rExt.ProofConfig = &receipt.ProofConfig{
			LRATCNFPath:   "/tmp/external/php.cnf",
			LRATProofPath: "/tmp/external/php.lrat",
			LRATExternal:  true,
		}
		if err := receipt.NormalizeAndSeal(rExt); err != nil {
			t.Fatalf("NormalizeAndSeal external LRAT: %v", err)
		}
	})

	t.Run("rejects invalid proof_config paths and unpaired LRAT", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name string
			cfg  receipt.ProofConfig
		}{
			{
				name: "unpaired_cnf_only",
				cfg:  receipt.ProofConfig{LRATCNFPath: "proofs/a.cnf"},
			},
			{
				name: "unpaired_proof_only",
				cfg:  receipt.ProofConfig{LRATProofPath: "proofs/a.lrat"},
			},
			{
				name: "external_without_paths",
				cfg:  receipt.ProofConfig{LRATExternal: true},
			},
			{
				name: "committed_cnf_parent_traversal",
				cfg:  receipt.ProofConfig{LRATCNFPath: "../a.cnf", LRATProofPath: "proofs/a.lrat"},
			},
			{
				name: "committed_proof_absolute",
				cfg:  receipt.ProofConfig{LRATCNFPath: "proofs/a.cnf", LRATProofPath: "/etc/passwd"},
			},
			{
				name: "external_cnf_nul_byte",
				cfg:  receipt.ProofConfig{LRATCNFPath: "/tmp/a\x00.cnf", LRATProofPath: "/tmp/a.lrat", LRATExternal: true},
			},
			{
				name: "lrat_obligation_id_spoofs_lean4",
				cfg:  receipt.ProofConfig{LRATCNFPath: "proofs/a.cnf", LRATProofPath: "proofs/a.lrat", LRATObligationID: "lean4.lake_build"},
			},
			{
				name: "lrat_obligation_id_spoofs_sshd",
				cfg:  receipt.ProofConfig{LRATCNFPath: "proofs/a.cnf", LRATProofPath: "proofs/a.lrat", LRATObligationID: "sshd.effective_config.non_regression"},
			},
			{
				name: "lrat_obligation_id_spoofs_agent_policy",
				cfg:  receipt.ProofConfig{LRATCNFPath: "proofs/a.cnf", LRATProofPath: "proofs/a.lrat", LRATObligationID: "agent.policy.non_expansion"},
			},
			{
				name: "lrat_obligation_id_empty_suffix",
				cfg:  receipt.ProofConfig{LRATCNFPath: "proofs/a.cnf", LRATProofPath: "proofs/a.lrat", LRATObligationID: "sat.lrat."},
			},
			{
				name: "lrat_obligation_id_outside_sat_lrat_namespace",
				cfg:  receipt.ProofConfig{LRATCNFPath: "proofs/a.cnf", LRATProofPath: "proofs/a.lrat", LRATObligationID: "sat.other.unsat"},
			},
			{
				name: "lean_dir_parent_traversal",
				cfg:  receipt.ProofConfig{LeanDir: "../formal"},
			},
			{
				name: "lean_dir_absolute",
				cfg:  receipt.ProofConfig{LeanDir: "/opt/lean"},
			},
			{
				name: "lean_dir_whitespace",
				cfg:  receipt.ProofConfig{LeanDir: "   "},
			},
			{
				name: "lean_axiom_empty",
				cfg:  receipt.ProofConfig{LeanDir: "formal", LeanApprovedAxioms: []string{"propext", "  "}},
			},
			{
				name: "lean_axiom_sorry_ax_forbidden",
				cfg:  receipt.ProofConfig{LeanDir: "formal", LeanApprovedAxioms: []string{"propext", "sorryAx"}},
			},
			{
				name: "lean_axiom_root_sorry_ax_forbidden",
				cfg:  receipt.ProofConfig{LeanDir: "formal", LeanApprovedAxioms: []string{"propext", "_root_.sorryAx"}},
			},
			{
				name: "quint_dir_parent_traversal",
				cfg:  receipt.ProofConfig{QuintDir: "../specs"},
			},
			{
				name: "quint_dir_whitespace",
				cfg:  receipt.ProofConfig{QuintDir: "   "},
			},
			{
				name: "quint_max_steps_negative",
				cfg:  receipt.ProofConfig{QuintDir: "specs", QuintMaxSteps: -1},
			},
			{
				name: "quint_invariants_without_dir",
				cfg:  receipt.ProofConfig{QuintInvariants: []string{"safetyInv"}},
			},
			{
				name: "quint_max_steps_without_dir",
				cfg:  receipt.ProofConfig{QuintMaxSteps: 5},
			},
			{
				name: "quint_inductive_without_dir",
				cfg:  receipt.ProofConfig{QuintInductiveInvariant: "indInv"},
			},
			{
				name: "quint_invariant_empty_entry",
				cfg:  receipt.ProofConfig{QuintDir: "specs", QuintInvariants: []string{"safetyInv", "  "}},
			},
			{
				name: "quint_invariant_embedded_whitespace",
				cfg:  receipt.ProofConfig{QuintDir: "specs", QuintInvariants: []string{"safety Inv"}},
			},
			{
				name: "quint_inductive_embedded_whitespace",
				cfg:  receipt.ProofConfig{QuintDir: "specs", QuintInductiveInvariant: "ind Inv"},
			},
			{
				name: "quint_invariant_unicode_whitespace",
				cfg:  receipt.ProofConfig{QuintDir: "specs", QuintInvariants: []string{"safety\u00a0Inv"}},
			},
			{
				name: "quint_inductive_vertical_tab",
				cfg:  receipt.ProofConfig{QuintDir: "specs", QuintInductiveInvariant: "ind\vInv"},
			},
			{
				name: "verus_dir_traversal",
				cfg:  receipt.ProofConfig{VerusDir: "../verus"},
			},
			{
				name: "verus_entries_without_dir",
				cfg:  receipt.ProofConfig{VerusEntries: []string{"src/lib.rs"}},
			},
			{
				name: "verus_entry_non_rs",
				cfg:  receipt.ProofConfig{VerusDir: "verus", VerusEntries: []string{"Cargo.toml"}},
			},
			{
				name: "kani_dir_traversal",
				cfg:  receipt.ProofConfig{KaniDir: "../kani"},
			},
			{
				name: "kani_harnesses_without_dir",
				cfg:  receipt.ProofConfig{KaniHarnesses: []string{"check_a"}},
			},
			{
				name: "kani_harness_flag_like",
				cfg:  receipt.ProofConfig{KaniDir: "kani", KaniHarnesses: []string{"--all"}},
			},
			{
				name: "sshd_config_traversal",
				cfg:  receipt.ProofConfig{SSHDSemanticDiff: true, SSHDConfigs: []string{"../sshd_config"}},
			},
			{
				name: "sshd_config_absolute",
				cfg:  receipt.ProofConfig{SSHDSemanticDiff: true, SSHDConfigs: []string{"/etc/ssh/sshd_config"}},
			},
			{
				name: "sshd_match_context_nul",
				cfg:  receipt.ProofConfig{SSHDSemanticDiff: true, SSHDMatchContext: "user=root\x00"},
			},
			{
				name: "tofu_external_without_plan",
				cfg:  receipt.ProofConfig{TofuExternal: true},
			},
			{
				name: "tofu_binary_exec_without_plan",
				cfg:  receipt.ProofConfig{TofuBinaryExec: true},
			},
			{
				name: "tofu_base_plan_without_plan",
				cfg:  receipt.ProofConfig{TofuBasePlanPath: "infra/base.json"},
			},
			{
				name: "tofu_obligation_id_without_plan",
				cfg:  receipt.ProofConfig{TofuObligationID: "tofu.effective_plan.non_regression"},
			},
			{
				name: "tofu_plan_traversal",
				cfg:  receipt.ProofConfig{TofuPlanPath: "../infra/plan.json"},
			},
			{
				name: "tofu_base_plan_absolute",
				cfg:  receipt.ProofConfig{TofuPlanPath: "infra/head.json", TofuBasePlanPath: "/etc/plan.json"},
			},
			{
				name: "tofu_obligation_id_invalid_prefix",
				cfg:  receipt.ProofConfig{TofuPlanPath: "infra/plan.json", TofuObligationID: "sat.lrat.unsat"},
			},
			{
				name: "tofu_obligation_id_empty_suffix",
				cfg:  receipt.ProofConfig{TofuPlanPath: "infra/plan.json", TofuObligationID: "tofu."},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				r := makeValidSealedReceipt(t)
				cfgCopy := tc.cfg
				r.ProofConfig = &cfgCopy
				if err := r.ValidateInvariants(); err == nil {
					t.Errorf("ValidateInvariants(%s) unexpectedly succeeded", tc.name)
				}
			})
		}
	})
}

func TestProofObligationEvidenceKindsAcceptanceAndScope(t *testing.T) {
	t.Parallel()

	for _, kind := range []model.EvidenceKind{
		model.EvidenceCheckedProofCertificate,
		model.EvidenceReplayableObligation,
	} {
		t.Run("accepts_"+string(kind), func(t *testing.T) {
			t.Parallel()
			in := makePassingAcceptanceInput(t)
			in.Receipt.Obligations = []receipt.ObligationEntry{
				{
					ID:              "proof.obligation." + string(kind),
					Version:         1,
					ProvenanceClass: model.ProvenanceIndependentlyVerified,
					Method:          model.MethodSATSMT,
					Outcome:         model.OutcomeProven,
					Engine:          receipt.ObligationEngine{Name: "latis-lrat", Version: "0.1.0"},
					Coverage:        receipt.ObligationCoverage{CompleteForScope: true},
					Evidence:        receipt.ObligationEvidence{Kind: kind, Digest: "sha256:" + strings.Repeat("c", 64)},
				},
			}
			if err := receipt.NormalizeAndSeal(in.Receipt); err != nil {
				t.Fatalf("NormalizeAndSeal: %v", err)
			}

			manifest := &receipt.RequiredManifest{
				Schema:              receipt.ManifestSchemaVersion,
				RequiredObligations: []string{"proof.obligation." + string(kind)},
			}
			scopeSt, scopeReasons := receipt.EvaluateScopeCompleteness(in.Receipt, manifest)
			if scopeSt != receipt.ScopeComplete || len(scopeReasons) != 0 {
				t.Fatalf("EvaluateScopeCompleteness = (%q, %v), want complete", scopeSt, scopeReasons)
			}

			res := receipt.EvaluateAcceptance(in)
			if !res.ChangeAccepted {
				t.Fatalf("EvaluateAcceptance rejected %s obligation: %+v", kind, res)
			}

			// Incomplete coverage must fail both scope completeness and acceptance.
			in.Receipt.Obligations[0].Coverage.CompleteForScope = false
			if err := receipt.NormalizeAndSeal(in.Receipt); err != nil {
				t.Fatalf("NormalizeAndSeal incomplete: %v", err)
			}
			if st, _ := receipt.EvaluateScopeCompleteness(in.Receipt, manifest); st != receipt.ScopeManifestUnmet {
				t.Fatalf("expected ScopeManifestUnmet for incomplete %s obligation, got %q", kind, st)
			}
			if resInc := receipt.EvaluateAcceptance(in); resInc.ChangeAccepted {
				t.Fatalf("expected rejection for incomplete %s obligation", kind)
			}
		})
	}

	t.Run("rejects_spoofed_builtin_obligation_engine_or_scope", func(t *testing.T) {
		t.Parallel()
		spoofCases := []struct {
			name string
			ob   receipt.ObligationEntry
		}{
			{
				name: "lrat_spoofing_lean4_lake_build",
				ob: receipt.ObligationEntry{
					ID:              "lean4.lake_build",
					ProvenanceClass: model.ProvenanceIndependentlyVerified,
					Method:          model.MethodSATSMT,
					Outcome:         model.OutcomeProven,
					Scope:           "dimacs-cnf+lrat/v1",
					Engine:          receipt.ObligationEngine{Name: "latis-lrat"},
					Coverage:        receipt.ObligationCoverage{CompleteForScope: true},
					Evidence:        receipt.ObligationEvidence{Kind: model.EvidenceCheckedProofCertificate},
				},
			},
			{
				name: "lrat_spoofing_agent_policy",
				ob: receipt.ObligationEntry{
					ID:              "agent.policy.non_expansion",
					ProvenanceClass: model.ProvenanceIndependentlyVerified,
					Method:          model.MethodSATSMT,
					Outcome:         model.OutcomeProven,
					Scope:           "dimacs-cnf+lrat/v1",
					Engine:          receipt.ObligationEngine{Name: "latis-lrat"},
					Coverage:        receipt.ObligationCoverage{CompleteForScope: true},
					Evidence:        receipt.ObligationEvidence{Kind: model.EvidenceCheckedProofCertificate},
				},
			},
			{
				name: "lrat_spoofing_sshd_diff",
				ob: receipt.ObligationEntry{
					ID:              "sshd.effective_config.non_regression:ssh/sshd_config",
					ProvenanceClass: model.ProvenanceIndependentlyVerified,
					Method:          model.MethodSATSMT,
					Outcome:         model.OutcomeProven,
					Scope:           "dimacs-cnf+lrat/v1",
					Engine:          receipt.ObligationEngine{Name: "latis-lrat"},
					Coverage:        receipt.ObligationCoverage{CompleteForScope: true},
					Evidence:        receipt.ObligationEvidence{Kind: model.EvidenceCheckedProofCertificate},
				},
			},
			{
				name: "sat_lrat_with_wrong_evidence_kind",
				ob: receipt.ObligationEntry{
					ID:              "sat.lrat.unsat",
					ProvenanceClass: model.ProvenanceIndependentlyVerified,
					Method:          model.MethodSATSMT,
					Outcome:         model.OutcomeProven,
					Scope:           "dimacs-cnf+lrat/v1",
					Engine:          receipt.ObligationEngine{Name: "latis-lrat"},
					Coverage:        receipt.ObligationCoverage{CompleteForScope: true},
					Evidence:        receipt.ObligationEvidence{Kind: model.EvidenceSolverResult},
				},
			},
			{
				name: "tofu_spoofed_engine_or_scope",
				ob: receipt.ObligationEntry{
					ID:              "tofu.effective_plan.non_regression",
					ProvenanceClass: model.ProvenanceIndependentlyVerified,
					Method:          model.MethodSymbolicContainment,
					Outcome:         model.OutcomeProven,
					Scope:           "dimacs-cnf+lrat/v1",
					Engine:          receipt.ObligationEngine{Name: "latis-lrat"},
					Coverage:        receipt.ObligationCoverage{CompleteForScope: true},
					Evidence:        receipt.ObligationEvidence{Kind: model.EvidenceReplayableObligation},
				},
			},
			{
				name: "tofu_missing_proof_config",
				ob: receipt.ObligationEntry{
					ID:              "tofu.effective_plan.non_regression",
					ProvenanceClass: model.ProvenanceIndependentlyVerified,
					Method:          model.MethodSymbolicContainment,
					Outcome:         model.OutcomeProven,
					Scope:           "tofu-plan/v1",
					Engine:          receipt.ObligationEngine{Name: "latis-tofu-diff"},
					Coverage:        receipt.ObligationCoverage{CompleteForScope: true},
					Evidence:        receipt.ObligationEvidence{Kind: model.EvidenceReplayableObligation},
				},
			},
			{
				name: "quint_spoofing_checked_proof_certificate",
				ob: receipt.ObligationEntry{
					ID:              "quint.spec.verify",
					ProvenanceClass: model.ProvenanceIndependentlyVerified,
					Method:          model.MethodWorkingDirCommand,
					Outcome:         model.OutcomeProven,
					Scope:           "quint-spec/v1",
					Engine:          receipt.ObligationEngine{Name: "quint"},
					Coverage:        receipt.ObligationCoverage{CompleteForScope: true},
					Evidence:        receipt.ObligationEvidence{Kind: model.EvidenceCheckedProofCertificate},
				},
			},
			{
				name: "quint_missing_proof_config_quint_dir",
				ob: receipt.ObligationEntry{
					ID:              "quint.spec.verify",
					ProvenanceClass: model.ProvenanceIndependentlyVerified,
					Method:          model.MethodWorkingDirCommand,
					Outcome:         model.OutcomeProven,
					Scope:           "quint-spec/v1",
					Engine:          receipt.ObligationEngine{Name: "quint"},
					Coverage:        receipt.ObligationCoverage{CompleteForScope: true},
					Evidence:        receipt.ObligationEvidence{Kind: model.EvidenceSolverResult},
				},
			},
			{
				name: "quint_rejects_outcome_passed",
				ob: receipt.ObligationEntry{
					ID:              "quint.spec.verify",
					ProvenanceClass: model.ProvenanceIndependentlyVerified,
					Method:          model.MethodWorkingDirCommand,
					Outcome:         model.OutcomePassed,
					Scope:           "quint-spec/v1",
					Engine:          receipt.ObligationEngine{Name: "quint"},
					Coverage:        receipt.ObligationCoverage{CompleteForScope: true},
					Evidence:        receipt.ObligationEvidence{Kind: model.EvidenceSolverResult},
				},
			},
		}
		for _, tc := range spoofCases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				in := makePassingAcceptanceInput(t)
				if tc.name == "quint_rejects_outcome_passed" {
					in.Receipt.ProofConfig = &receipt.ProofConfig{QuintDir: "specs"}
				}
				in.Receipt.Obligations = []receipt.ObligationEntry{tc.ob}
				if err := receipt.NormalizeAndSeal(in.Receipt); err != nil {
					t.Fatalf("NormalizeAndSeal: %v", err)
				}
				manifest := &receipt.RequiredManifest{
					Schema:              receipt.ManifestSchemaVersion,
					RequiredObligations: []string{tc.ob.ID},
				}
				if st, _ := receipt.EvaluateScopeCompleteness(in.Receipt, manifest); st != receipt.ScopeManifestUnmet {
					t.Fatalf("expected ScopeManifestUnmet for spoofed obligation %s, got %q", tc.name, st)
				}
				if res := receipt.EvaluateAcceptance(in); res.ChangeAccepted {
					t.Fatalf("expected EvaluateAcceptance to reject spoofed obligation %s", tc.name)
				}
			})
		}
	})

	t.Run("rejects_external_lrat_in_evaluate_acceptance_even_with_allow_env_skip", func(t *testing.T) {
		t.Parallel()
		in := makePassingAcceptanceInput(t)
		in.AllowEnvironmentalSkip = true
		in.Replay = receipt.ReplayEnvironmentalSkipped
		in.Receipt.ProofConfig = &receipt.ProofConfig{
			LRATCNFPath:   "/tmp/external/php.cnf",
			LRATProofPath: "/tmp/external/php.lrat",
			LRATExternal:  true,
		}
		if err := receipt.NormalizeAndSeal(in.Receipt); err != nil {
			t.Fatalf("NormalizeAndSeal: %v", err)
		}
		res := receipt.EvaluateAcceptance(in)
		if res.ChangeAccepted {
			t.Fatalf("expected EvaluateAcceptance to reject LRATExternal=true, got %+v", res)
		}
	})

	t.Run("rejects_external_tofu_in_evaluate_acceptance_even_with_allow_env_skip", func(t *testing.T) {
		t.Parallel()
		in := makePassingAcceptanceInput(t)
		in.AllowEnvironmentalSkip = true
		in.Replay = receipt.ReplayEnvironmentalSkipped
		in.Receipt.ProofConfig = &receipt.ProofConfig{
			TofuPlanPath: "/tmp/external/plan.json",
			TofuExternal: true,
		}
		if err := receipt.NormalizeAndSeal(in.Receipt); err != nil {
			t.Fatalf("NormalizeAndSeal: %v", err)
		}
		res := receipt.EvaluateAcceptance(in)
		if res.ChangeAccepted {
			t.Fatalf("expected EvaluateAcceptance to reject TofuExternal=true, got %+v", res)
		}
	})

	t.Run("rejects_tofu_obligation_mismatched_id_or_working_dir_for_json", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name   string
			cfg    receipt.ProofConfig
			method model.EvidenceMethod
			hasEnv bool
		}{
			{
				name:   "mismatched_obligation_id",
				cfg:    receipt.ProofConfig{TofuPlanPath: "infra/plan.json", TofuObligationID: "tofu.other"},
				method: model.MethodSymbolicContainment,
			},
			{
				name:   "working_dir_method_for_json_plan",
				cfg:    receipt.ProofConfig{TofuPlanPath: "infra/plan.json"},
				method: model.MethodWorkingDirCommand,
				hasEnv: true,
			},
		} {
			in := makePassingAcceptanceInput(t)
			cfgCopy := tc.cfg
			in.Receipt.ProofConfig = &cfgCopy
			in.Receipt.ExecutionContext.HasEnvironmentalChecks = tc.hasEnv
			in.Receipt.Obligations = []receipt.ObligationEntry{
				{
					ID:              "tofu.effective_plan.non_regression",
					ProvenanceClass: model.ProvenanceIndependentlyVerified,
					Method:          tc.method,
					Outcome:         model.OutcomeProven,
					Scope:           "tofu-plan/v1",
					Engine:          receipt.ObligationEngine{Name: "latis-tofu-diff"},
					Coverage:        receipt.ObligationCoverage{CompleteForScope: true},
					Evidence:        receipt.ObligationEvidence{Kind: model.EvidenceReplayableObligation},
				},
			}
			if err := receipt.NormalizeAndSeal(in.Receipt); err != nil {
				t.Fatalf("NormalizeAndSeal(%s): %v", tc.name, err)
			}
			if res := receipt.EvaluateAcceptance(in); res.ChangeAccepted {
				t.Fatalf("expected EvaluateAcceptance to reject %s, got %+v", tc.name, res)
			}
		}
	})

	t.Run("rejects_tofu_r2_binding_violations", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name      string
			cfg       receipt.ProofConfig
			obs       []receipt.ObligationEntry
			hasEnv    bool
			ctxAssump []string
		}{
			{
				name: "missing_obligation_without_manifest",
				cfg:  receipt.ProofConfig{TofuPlanPath: "infra/plan.json"},
				obs:  nil,
			},
			{
				name: "committed_tfplan_claiming_symbolic",
				cfg:  receipt.ProofConfig{TofuPlanPath: "infra/plan.tfplan"},
				obs: []receipt.ObligationEntry{{
					ID: "tofu.effective_plan.non_regression", ProvenanceClass: model.ProvenanceIndependentlyVerified,
					Method: model.MethodSymbolicContainment, Outcome: model.OutcomeProven, Scope: "tofu-plan/v1",
					Engine: receipt.ObligationEngine{Name: "latis-tofu-diff"}, Coverage: receipt.ObligationCoverage{CompleteForScope: true},
					Evidence: receipt.ObligationEvidence{Kind: model.EvidenceReplayableObligation},
				}},
			},
			{
				name: "committed_json_with_external_assumption",
				cfg:  receipt.ProofConfig{TofuPlanPath: "infra/plan.json"},
				obs: []receipt.ObligationEntry{{
					ID: "tofu.effective_plan.non_regression", ProvenanceClass: model.ProvenanceIndependentlyVerified,
					Method: model.MethodSymbolicContainment, Outcome: model.OutcomeProven, Scope: "tofu-plan/v1",
					Engine: receipt.ObligationEngine{Name: "latis-tofu-diff"}, Coverage: receipt.ObligationCoverage{CompleteForScope: true},
					Assumptions: []string{"external_tofu_plan_files"},
					Evidence:    receipt.ObligationEvidence{Kind: model.EvidenceReplayableObligation},
				}},
			},
		} {
			in := makePassingAcceptanceInput(t)
			cfgCopy := tc.cfg
			in.Receipt.ProofConfig = &cfgCopy
			in.Receipt.Obligations = tc.obs
			in.Receipt.ExecutionContext.HasEnvironmentalChecks = tc.hasEnv
			in.Receipt.ExecutionContext.Assumptions = tc.ctxAssump
			if err := receipt.NormalizeAndSeal(in.Receipt); err != nil {
				t.Fatalf("NormalizeAndSeal(%s): %v", tc.name, err)
			}
			if st, _ := receipt.EvaluateScopeCompleteness(in.Receipt, nil); tc.obs == nil && st != receipt.ScopeManifestUnmet {
				t.Fatalf("%s: expected ScopeManifestUnmet without manifest, got %q", tc.name, st)
			}
			if res := receipt.EvaluateAcceptance(in); res.ChangeAccepted {
				t.Fatalf("%s: expected EvaluateAcceptance to reject, got %+v", tc.name, res)
			}
		}
	})

	t.Run("rejects_external_smt_and_spoofed_smt_obligations_in_evaluate_acceptance", func(t *testing.T) {
		t.Parallel()
		in := makePassingAcceptanceInput(t)
		in.AllowEnvironmentalSkip = true
		in.Replay = receipt.ReplayEnvironmentalSkipped
		in.Receipt.ProofConfig = &receipt.ProofConfig{
			SMTProblemPath: "/tmp/external/p.smt2",
			SMTProofPath:   "/tmp/external/p.alethe",
			SMTExternal:    true,
		}
		if err := receipt.NormalizeAndSeal(in.Receipt); err != nil {
			t.Fatalf("NormalizeAndSeal: %v", err)
		}
		if res := receipt.EvaluateAcceptance(in); res.ChangeAccepted {
			t.Fatalf("expected EvaluateAcceptance to reject SMTExternal=true, got %+v", res)
		}

		spoofed := makePassingAcceptanceInput(t)
		spoofed.Receipt.Obligations = []receipt.ObligationEntry{{
			ID:              "smt.cert.unsat",
			ProvenanceClass: model.ProvenanceIndependentlyVerified,
			Method:          model.MethodSATSMT,
			Outcome:         model.OutcomeProven,
			Scope:           "smtlib2+cert/v1",
			Engine:          receipt.ObligationEngine{Name: "latis-smtcert"},
			Coverage:        receipt.ObligationCoverage{CompleteForScope: true},
			Evidence:        receipt.ObligationEvidence{Kind: model.EvidenceCheckedProofCertificate},
		}}
		if err := receipt.NormalizeAndSeal(spoofed.Receipt); err != nil {
			t.Fatalf("NormalizeAndSeal spoofed: %v", err)
		}
		if res := receipt.EvaluateAcceptance(spoofed); res.ChangeAccepted {
			t.Fatalf("expected EvaluateAcceptance to reject static latis-smtcert engine on smt.cert.unsat, got %+v", res)
		}

		replayOnly := makePassingAcceptanceInput(t)
		replayOnly.Receipt.Obligations = []receipt.ObligationEntry{{
			ID:              "smt.cert.custom",
			ProvenanceClass: model.ProvenanceIndependentlyVerified,
			Method:          model.MethodSATSMT,
			Outcome:         model.OutcomeProven,
			Scope:           "smtlib2+cert/v1",
			Engine:          receipt.ObligationEngine{Name: "carcara"},
			Coverage:        receipt.ObligationCoverage{CompleteForScope: true},
			Evidence:        receipt.ObligationEvidence{Kind: model.EvidenceReplayableObligation},
		}}
		if err := receipt.NormalizeAndSeal(replayOnly.Receipt); err != nil {
			t.Fatalf("NormalizeAndSeal replayOnly: %v", err)
		}
		if res := receipt.EvaluateAcceptance(replayOnly); res.ChangeAccepted {
			t.Fatalf("expected EvaluateAcceptance to reject replayable_obligation on smt.cert.*, got %+v", res)
		}

		// Missing ProofConfig must be rejected even if engine/digests look valid.
		missingCfg := makePassingAcceptanceInput(t)
		missingCfg.Receipt.Obligations = []receipt.ObligationEntry{{
			ID:               "smt.cert.unsat",
			ProvenanceClass:  model.ProvenanceIndependentlyVerified,
			Method:           model.MethodSATSMT,
			Outcome:          model.OutcomeProven,
			Scope:            "smtlib2+cert/v1",
			ObligationDigest: "sha256:1111",
			Engine:           receipt.ObligationEngine{Name: "ethos"},
			Coverage:         receipt.ObligationCoverage{CompleteForScope: true},
			Evidence:         receipt.ObligationEvidence{Kind: model.EvidenceCheckedProofCertificate, Digest: "sha256:2222"},
		}}
		if err := receipt.NormalizeAndSeal(missingCfg.Receipt); err != nil {
			t.Fatalf("NormalizeAndSeal missingCfg: %v", err)
		}
		if res := receipt.EvaluateAcceptance(missingCfg); res.ChangeAccepted {
			t.Fatalf("expected EvaluateAcceptance to reject smt.cert.unsat without ProofConfig, got %+v", res)
		}

		// Missing digests must be rejected.
		missingDigests := makePassingAcceptanceInput(t)
		missingDigests.Receipt.ProofConfig = &receipt.ProofConfig{
			SMTProblemPath: "proofs/m.smt2",
			SMTProofPath:   "proofs/m.cpc",
			SMTFormat:      "cpc",
		}
		missingDigests.Receipt.Obligations = []receipt.ObligationEntry{{
			ID:              "smt.cert.unsat",
			ProvenanceClass: model.ProvenanceIndependentlyVerified,
			Method:          model.MethodSATSMT,
			Outcome:         model.OutcomeProven,
			Scope:           "smtlib2+cert/v1",
			Engine:          receipt.ObligationEngine{Name: "ethos"},
			Coverage:        receipt.ObligationCoverage{CompleteForScope: true},
			Evidence:        receipt.ObligationEvidence{Kind: model.EvidenceCheckedProofCertificate},
		}}
		if err := receipt.NormalizeAndSeal(missingDigests.Receipt); err != nil {
			t.Fatalf("NormalizeAndSeal missingDigests: %v", err)
		}
		if res := receipt.EvaluateAcceptance(missingDigests); res.ChangeAccepted {
			t.Fatalf("expected EvaluateAcceptance to reject smt.cert.unsat without digests, got %+v", res)
		}

		// Format mismatch (alethe vs ethos) must be rejected.
		fmtMismatch := makePassingAcceptanceInput(t)
		fmtMismatch.Receipt.ProofConfig = &receipt.ProofConfig{
			SMTProblemPath: "proofs/m.smt2",
			SMTProofPath:   "proofs/m.alethe",
			SMTFormat:      "alethe",
		}
		fmtMismatch.Receipt.Obligations = []receipt.ObligationEntry{{
			ID:               "smt.cert.unsat",
			ProvenanceClass:  model.ProvenanceIndependentlyVerified,
			Method:           model.MethodSATSMT,
			Outcome:          model.OutcomeProven,
			Scope:            "smtlib2+cert/v1",
			ObligationDigest: "sha256:1111",
			Engine:           receipt.ObligationEngine{Name: "ethos"},
			Coverage:         receipt.ObligationCoverage{CompleteForScope: true},
			Evidence:         receipt.ObligationEvidence{Kind: model.EvidenceCheckedProofCertificate, Digest: "sha256:2222"},
		}}
		if err := receipt.NormalizeAndSeal(fmtMismatch.Receipt); err != nil {
			t.Fatalf("NormalizeAndSeal fmtMismatch: %v", err)
		}
		if res := receipt.EvaluateAcceptance(fmtMismatch); res.ChangeAccepted {
			t.Fatalf("expected EvaluateAcceptance to reject format/engine mismatch, got %+v", res)
		}

		// allow_environmental_skip must never accept an un-replayed smt.cert.* receipt.
		envSkip := makePassingAcceptanceInput(t)
		envSkip.AllowEnvironmentalSkip = true
		envSkip.DeterministicReplayMatched = true
		envSkip.Replay = receipt.ReplayEnvironmentalSkipped
		envSkip.Receipt.ProofConfig = &receipt.ProofConfig{
			SMTProblemPath: "proofs/m.smt2",
			SMTProofPath:   "proofs/m.cpc",
			SMTFormat:      "cpc",
		}
		envSkip.Receipt.Obligations = []receipt.ObligationEntry{{
			ID:               "smt.cert.unsat",
			ProvenanceClass:  model.ProvenanceIndependentlyVerified,
			Method:           model.MethodSATSMT,
			Outcome:          model.OutcomeProven,
			Scope:            "smtlib2+cert/v1",
			ObligationDigest: "sha256:1111",
			Engine:           receipt.ObligationEngine{Name: "ethos"},
			Coverage:         receipt.ObligationCoverage{CompleteForScope: true},
			Evidence:         receipt.ObligationEvidence{Kind: model.EvidenceCheckedProofCertificate, Digest: "sha256:2222"},
		}}
		if err := receipt.NormalizeAndSeal(envSkip.Receipt); err != nil {
			t.Fatalf("NormalizeAndSeal envSkip: %v", err)
		}
		if res := receipt.EvaluateAcceptance(envSkip); res.ChangeAccepted {
			t.Fatalf("expected EvaluateAcceptance to reject ReplayEnvironmentalSkipped for smt.cert.unsat even with AllowEnvironmentalSkip=true, got %+v", res)
		}

		// Check-only smt-cert receipt without ProofConfig/Obligations must still ignore AllowEnvironmentalSkip.
		checkOnly := makePassingAcceptanceInput(t)
		checkOnly.AllowEnvironmentalSkip = true
		checkOnly.DeterministicReplayMatched = true
		checkOnly.Replay = receipt.ReplayEnvironmentalSkipped
		checkOnly.Receipt.Checks = append(checkOnly.Receipt.Checks, receipt.CheckEntry{
			Name:           "smt-cert",
			Passed:         true,
			Outcome:        model.OutcomeProven,
			EvidenceMethod: model.MethodWorkingDirCommand,
			Environmental:  true,
		})
		if err := receipt.NormalizeAndSeal(checkOnly.Receipt); err != nil {
			t.Fatalf("NormalizeAndSeal checkOnly: %v", err)
		}
		if res := receipt.EvaluateAcceptance(checkOnly); res.ChangeAccepted {
			t.Fatalf("expected EvaluateAcceptance to reject ReplayEnvironmentalSkipped for check-only smt-cert receipt, got %+v", res)
		}

		// Colon-qualified check-only smt-cert:foo receipt must also ignore AllowEnvironmentalSkip.
		checkOnlyQualified := makePassingAcceptanceInput(t)
		checkOnlyQualified.AllowEnvironmentalSkip = true
		checkOnlyQualified.DeterministicReplayMatched = true
		checkOnlyQualified.Replay = receipt.ReplayEnvironmentalSkipped
		checkOnlyQualified.Receipt.Checks = append(checkOnlyQualified.Receipt.Checks, receipt.CheckEntry{
			Name:           "smt-cert:foo",
			Passed:         true,
			Outcome:        model.OutcomeProven,
			EvidenceMethod: model.MethodWorkingDirCommand,
			Environmental:  true,
		})
		if err := receipt.NormalizeAndSeal(checkOnlyQualified.Receipt); err != nil {
			t.Fatalf("NormalizeAndSeal checkOnlyQualified: %v", err)
		}
		if res := receipt.EvaluateAcceptance(checkOnlyQualified); res.ChangeAccepted {
			t.Fatalf("expected EvaluateAcceptance to reject ReplayEnvironmentalSkipped for check-only smt-cert:foo receipt, got %+v", res)
		}

		valid := makePassingAcceptanceInput(t)
		valid.Receipt.ProofConfig = &receipt.ProofConfig{
			SMTProblemPath: "proofs/m.smt2",
			SMTProofPath:   "proofs/m.cpc",
			SMTFormat:      "cpc",
		}
		valid.Receipt.Obligations = []receipt.ObligationEntry{{
			ID:               "smt.cert.unsat",
			ProvenanceClass:  model.ProvenanceIndependentlyVerified,
			Method:           model.MethodSATSMT,
			Outcome:          model.OutcomeProven,
			Scope:            "smtlib2+cert/v1",
			ObligationDigest: "sha256:1111",
			Engine:           receipt.ObligationEngine{Name: "ethos"},
			Coverage:         receipt.ObligationCoverage{CompleteForScope: true},
			Evidence:         receipt.ObligationEvidence{Kind: model.EvidenceCheckedProofCertificate, Digest: "sha256:2222"},
		}}
		if err := receipt.NormalizeAndSeal(valid.Receipt); err != nil {
			t.Fatalf("NormalizeAndSeal valid: %v", err)
		}
		if res := receipt.EvaluateAcceptance(valid); !res.ChangeAccepted {
			t.Fatalf("expected EvaluateAcceptance to accept valid ethos smt.cert.unsat obligation with ProofConfig+digests+ReplayMatched, got %+v", res)
		}
	})
}

func TestReceiptRejectsInvalidReservedEvidence(t *testing.T) {
	t.Parallel()
	r := makeValidSealedReceipt(t)
	data, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{`1e309`, `1e-1001`, "\"\xff\"", `{"n":1,"n":2}`, `{"n":1,"N":2}`} {
		input := string(data[:len(data)-1]) + `,"model_changes":` + raw + `}`
		if _, err := receipt.ParseReceipt([]byte(input)); err == nil {
			t.Errorf("parsed invalid model_changes %q", raw)
		}
	}
	for _, tc := range []struct {
		field *json.RawMessage
		raw   string
	}{
		{&r.ModelChanges, `{"n":1,"n":2}`},
		{&r.CheckBounds, `[{"n":1,"N":2}]`},
		{&r.TraceCoverage, "\"\x00\""},
		{&r.SemanticRelation, `true false`},
	} {
		*tc.field = json.RawMessage(tc.raw)
		if err := r.ValidateInvariants(); err == nil {
			t.Errorf("accepted invalid raw evidence %q", tc.raw)
		}
		*tc.field = nil
	}
}

func TestParseReceiptDistinguishesWrongKindJSONDocuments(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name     string
		payload  string
		wantHint string
	}{
		{
			name:     "plan_report",
			payload:  `{"base_branch":"main","total_steps":1,"steps":[]}`,
			wantHint: "remediation plan report",
		},
		{
			name:     "scan_report",
			payload:  `{"repo":".","files_scanned":3,"findings":[],"assets":[]}`,
			wantHint: "scan or probe report",
		},
		{
			name:     "diff_gate_report",
			payload:  `{"gate_status":"PASS","regressions":[],"compat_issues":[]}`,
			wantHint: "diff gate report",
		},
		{
			name:     "verify_step_report",
			payload:  `{"schema_version":"latis-verify-step/v1","verdict":"passed","checks":[]}`,
			wantHint: "verify-step report",
		},
		{
			name:     "migration_report",
			payload:  `{"runner":"dry-run","max_retries":2,"steps":[]}`,
			wantHint: "migration report",
		},
		{
			name:     "required_manifest",
			payload:  `{"schema":"latis-required-checks/v1","required_checks":["latis-diff"]}`,
			wantHint: "required-checks manifest",
		},
		{
			name:     "agent_policy",
			payload:  `{"schema":"latis-agent-policy/v1","read_only":true}`,
			wantHint: "agent policy document",
		},
		{
			name:     "cyclonedx_cbom",
			payload:  `{"bomFormat":"CycloneDX","specVersion":"1.7"}`,
			wantHint: "CycloneDX CBOM report",
		},
		{
			name:     "sarif_report",
			payload:  `{"version":"2.1.0","runs":[]}`,
			wantHint: "SARIF report",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := receipt.ParseReceipt([]byte(tc.payload))
			if err == nil {
				t.Fatalf("ParseReceipt(%s) unexpectedly succeeded", tc.name)
			}
			if !strings.Contains(err.Error(), tc.wantHint) {
				t.Fatalf("ParseReceipt(%s) error = %q, want hint %q", tc.name, err.Error(), tc.wantHint)
			}
			if strings.Contains(err.Error(), "latis migrate") {
				t.Fatalf("ParseReceipt(%s) error must not recommend retired 'latis migrate': %q", tc.name, err.Error())
			}
		})
	}
}

func TestRustProofReceiptObligationBindingAndNonSkippability(t *testing.T) {
	t.Parallel()

	spoofCases := []struct {
		name string
		cfg  *receipt.ProofConfig
		ob   receipt.ObligationEntry
	}{
		{
			name: "verus_missing_proof_config_dir",
			ob: receipt.ObligationEntry{
				ID:              "verus.spec.verify",
				ProvenanceClass: model.ProvenanceIndependentlyVerified,
				Method:          model.MethodWorkingDirCommand,
				Outcome:         model.OutcomeProven,
				Scope:           "verus-spec/v1",
				Engine:          receipt.ObligationEngine{Name: "verus"},
				Coverage:        receipt.ObligationCoverage{CompleteForScope: true},
				Evidence:        receipt.ObligationEvidence{Kind: model.EvidenceCheckedProofCertificate, Digest: "sha256:1111"},
			},
		},
		{
			name: "verus_wrong_evidence_kind",
			cfg:  &receipt.ProofConfig{VerusDir: "verus"},
			ob: receipt.ObligationEntry{
				ID:              "verus.spec.verify",
				ProvenanceClass: model.ProvenanceIndependentlyVerified,
				Method:          model.MethodWorkingDirCommand,
				Outcome:         model.OutcomeProven,
				Scope:           "verus-spec/v1",
				Engine:          receipt.ObligationEngine{Name: "verus"},
				Coverage:        receipt.ObligationCoverage{CompleteForScope: true},
				Evidence:        receipt.ObligationEvidence{Kind: model.EvidenceSolverResult, Digest: "sha256:1111"},
			},
		},
		{
			name: "verus_missing_digest",
			cfg:  &receipt.ProofConfig{VerusDir: "verus"},
			ob: receipt.ObligationEntry{
				ID:              "verus.spec.verify",
				ProvenanceClass: model.ProvenanceIndependentlyVerified,
				Method:          model.MethodWorkingDirCommand,
				Outcome:         model.OutcomeProven,
				Scope:           "verus-spec/v1",
				Engine:          receipt.ObligationEngine{Name: "verus"},
				Coverage:        receipt.ObligationCoverage{CompleteForScope: true},
				Evidence:        receipt.ObligationEvidence{Kind: model.EvidenceCheckedProofCertificate},
			},
		},
		{
			name: "kani_wrong_engine",
			cfg:  &receipt.ProofConfig{KaniDir: "kani"},
			ob: receipt.ObligationEntry{
				ID:              "kani.harness.verify",
				ProvenanceClass: model.ProvenanceIndependentlyVerified,
				Method:          model.MethodWorkingDirCommand,
				Outcome:         model.OutcomeProven,
				Scope:           "kani-harness/v1",
				Engine:          receipt.ObligationEngine{Name: "verus"},
				Coverage:        receipt.ObligationCoverage{CompleteForScope: true},
				Evidence:        receipt.ObligationEvidence{Kind: model.EvidenceCheckedProofCertificate, Digest: "sha256:2222"},
			},
		},
		{
			name: "rustproof_prefix_cannot_satisfy_acceptance",
			cfg:  &receipt.ProofConfig{VerusDir: "verus"},
			ob: receipt.ObligationEntry{
				ID:              "rustproof.spec.anti_drift",
				ProvenanceClass: model.ProvenanceIndependentlyVerified,
				Method:          model.MethodWorkingDirCommand,
				Outcome:         model.OutcomeProven,
				Scope:           "verus-spec/v1",
				Engine:          receipt.ObligationEngine{Name: "verus"},
				Coverage:        receipt.ObligationCoverage{CompleteForScope: true},
				Evidence:        receipt.ObligationEvidence{Kind: model.EvidenceCheckedProofCertificate, Digest: "sha256:3333"},
			},
		},
	}

	for _, tc := range spoofCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			in := makePassingAcceptanceInput(t)
			in.Receipt.ProofConfig = tc.cfg
			in.Receipt.Obligations = []receipt.ObligationEntry{tc.ob}
			if err := receipt.NormalizeAndSeal(in.Receipt); err != nil {
				t.Fatalf("NormalizeAndSeal: %v", err)
			}
			manifest := &receipt.RequiredManifest{
				Schema:              receipt.ManifestSchemaVersion,
				RequiredObligations: []string{tc.ob.ID},
			}
			if st, _ := receipt.EvaluateScopeCompleteness(in.Receipt, manifest); st != receipt.ScopeManifestUnmet {
				t.Fatalf("expected ScopeManifestUnmet for %s, got %q", tc.name, st)
			}
			if res := receipt.EvaluateAcceptance(in); res.ChangeAccepted {
				t.Fatalf("expected rejection for %s, got accepted: %+v", tc.name, res)
			}
		})
	}

	t.Run("missing_verus_and_kani_obligations_rejected", func(t *testing.T) {
		t.Parallel()
		for _, cfg := range []*receipt.ProofConfig{{VerusDir: "verus"}, {KaniDir: "kani"}} {
			in := makePassingAcceptanceInput(t)
			in.Receipt.ProofConfig = cfg
			in.Receipt.Obligations = nil
			if err := receipt.NormalizeAndSeal(in.Receipt); err != nil {
				t.Fatalf("NormalizeAndSeal: %v", err)
			}
			if st, _ := receipt.EvaluateScopeCompleteness(in.Receipt, nil); st != receipt.ScopeManifestUnmet {
				t.Fatalf("expected ScopeManifestUnmet for missing obligation with %+v, got %q", cfg, st)
			}
			if res := receipt.EvaluateAcceptance(in); res.ChangeAccepted {
				t.Fatalf("expected acceptance rejected for missing obligation with %+v", cfg)
			}
		}
	})

	t.Run("allow_environmental_skip_never_bypasses_rustproof_and_valid_verus_accepted", func(t *testing.T) {
		t.Parallel()
		valid := makePassingAcceptanceInput(t)
		valid.Receipt.ProofConfig = &receipt.ProofConfig{VerusDir: "verus"}
		valid.Receipt.Obligations = []receipt.ObligationEntry{{
			ID:              "verus.spec.verify",
			ProvenanceClass: model.ProvenanceIndependentlyVerified,
			Method:          model.MethodWorkingDirCommand,
			Outcome:         model.OutcomeProven,
			Scope:           "verus-spec/v1",
			Engine:          receipt.ObligationEngine{Name: "verus"},
			Coverage:        receipt.ObligationCoverage{CompleteForScope: true},
			Evidence:        receipt.ObligationEvidence{Kind: model.EvidenceCheckedProofCertificate, Digest: "sha256:4444"},
		}}
		if err := receipt.NormalizeAndSeal(valid.Receipt); err != nil {
			t.Fatalf("NormalizeAndSeal valid: %v", err)
		}
		if res := receipt.EvaluateAcceptance(valid); !res.ChangeAccepted {
			t.Fatalf("expected valid replayed verus obligation accepted, got %+v", res)
		}

		skipped := valid
		skipped.Replay = receipt.ReplayEnvironmentalSkipped
		skipped.AllowEnvironmentalSkip = true
		skipped.DeterministicReplayMatched = true
		if res := receipt.EvaluateAcceptance(skipped); res.ChangeAccepted {
			t.Fatalf("expected AllowEnvironmentalSkip rejected for verus receipt, got %+v", res)
		}
	})
}

func TestPolicyDiffReceiptBindingAndFailClosedGuards(t *testing.T) {
	t.Parallel()

	newBase := func(t *testing.T) *receipt.Receipt {
		t.Helper()
		r := makeValidSealedReceipt(t)
		r.ChangedFiles = []string{"policies/authz.cedar"}
		r.ProofConfig = &receipt.ProofConfig{
			PolicyDiffPath:         "policies/authz.cedar",
			PolicyDiffFormat:       "cedar",
			PolicyDiffObligationID: "policydiff.authz",
		}
		r.Obligations = []receipt.ObligationEntry{{
			ID:               "policydiff.authz",
			Version:          1,
			ProvenanceClass:  model.ProvenanceIndependentlyVerified,
			Method:           model.MethodSymbolicContainment,
			Outcome:          model.OutcomeProven,
			Scope:            "policy-containment/v1",
			SemanticsDigest:  receipt.SHA256Digest([]byte("policy-containment/v1")),
			ObligationDigest: receipt.SHA256Digest([]byte("ob")),
			Engine:           receipt.ObligationEngine{Name: "latis-policy-diff"},
			Coverage:         receipt.ObligationCoverage{CompleteForScope: true},
			Evidence: receipt.ObligationEvidence{
				Kind:   model.EvidenceReplayableObligation,
				Digest: receipt.SHA256Digest([]byte("ev")),
			},
		}}
		if err := receipt.NormalizeAndSeal(r); err != nil {
			t.Fatalf("seal receipt: %v", err)
		}
		return r
	}

	// Valid bound receipt passes scope and acceptance on matched replay.
	valid := newBase(t)
	if scope, reasons := receipt.EvaluateScopeCompleteness(valid, nil); scope != receipt.ScopeComplete {
		t.Fatalf("expected complete scope, got %s (%v)", scope, reasons)
	}
	res := receipt.EvaluateAcceptance(receipt.AcceptanceInput{
		Receipt:                    valid,
		Integrity:                  receipt.IntegrityValid,
		GitBinding:                 receipt.GitBindingValid,
		Replay:                     receipt.ReplayMatched,
		DeterministicReplayMatched: true,
		ScopeCompleteness:          receipt.ScopeComplete,
	})
	if !res.ChangeAccepted {
		t.Fatalf("expected valid policy-diff receipt accepted, got %+v", res)
	}

	// Environmental skip never satisfies policy-diff receipts.
	skipped := receipt.EvaluateAcceptance(receipt.AcceptanceInput{
		Receipt:                    valid,
		Integrity:                  receipt.IntegrityValid,
		GitBinding:                 receipt.GitBindingValid,
		Replay:                     receipt.ReplayEnvironmentalSkipped,
		DeterministicReplayMatched: true,
		AllowEnvironmentalSkip:     true,
		ScopeCompleteness:          receipt.ScopeComplete,
	})
	if skipped.ChangeAccepted {
		t.Fatalf("expected environmental skip rejected for policy-diff receipt, got %+v", skipped)
	}

	// Unbound receipt touching a .rego file is not blocked now that policy-diff is retired,
	// whereas a legacy receipt declaring a policy-diff check without proof_config still fails closed.
	plainRego := makeValidSealedReceipt(t)
	plainRego.ChangedFiles = []string{"policies/authz.rego"}
	if err := receipt.NormalizeAndSeal(plainRego); err != nil {
		t.Fatal(err)
	}
	if scope, reasons := receipt.EvaluateScopeCompleteness(plainRego, nil); scope != receipt.ScopeComplete {
		t.Fatalf("expected unbound .rego change without policy-diff config to keep complete scope, got %s (%v)", scope, reasons)
	}
	missingCfg := makeValidSealedReceipt(t)
	missingCfg.Checks = append(missingCfg.Checks, receipt.CheckEntry{
		Name:           "policy-diff",
		Passed:         true,
		Outcome:        model.OutcomeProven,
		EvidenceMethod: model.MethodSymbolicContainment,
	})
	if err := receipt.NormalizeAndSeal(missingCfg); err != nil {
		t.Fatal(err)
	}
	if scope, _ := receipt.EvaluateScopeCompleteness(missingCfg, nil); scope == receipt.ScopeComplete {
		t.Fatal("expected policy-diff check without proof_config.policy_diff_path to fail scope completeness")
	}

	// Uncovered second file fails closed.
	uncovered := newBase(t)
	uncovered.ChangedFiles = []string{"policies/authz.cedar", "policies/extra.rego"}
	if err := receipt.NormalizeAndSeal(uncovered); err != nil {
		t.Fatal(err)
	}
	if scope, _ := receipt.EvaluateScopeCompleteness(uncovered, nil); scope == receipt.ScopeComplete {
		t.Fatal("expected uncovered .rego change to fail scope completeness")
	}

	// Spoofed policy-diff:* obligation without proof_config fails closed.
	spoofed := makeValidSealedReceipt(t)
	spoofed.Obligations = []receipt.ObligationEntry{{
		ID:               "policy-diff:spoof",
		ProvenanceClass:  model.ProvenanceIndependentlyVerified,
		Method:           model.MethodSymbolicContainment,
		Outcome:          model.OutcomeProven,
		Scope:            "policy-containment/v1",
		ObligationDigest: receipt.SHA256Digest([]byte("ob")),
		Engine:           receipt.ObligationEngine{Name: "latis-policy-diff"},
		Coverage:         receipt.ObligationCoverage{CompleteForScope: true},
		Evidence: receipt.ObligationEvidence{
			Kind:   model.EvidenceReplayableObligation,
			Digest: receipt.SHA256Digest([]byte("ev")),
		},
	}}
	if err := receipt.NormalizeAndSeal(spoofed); err != nil {
		t.Fatal(err)
	}
	spoofRes := receipt.EvaluateAcceptance(receipt.AcceptanceInput{
		Receipt:                    spoofed,
		Integrity:                  receipt.IntegrityValid,
		GitBinding:                 receipt.GitBindingValid,
		Replay:                     receipt.ReplayMatched,
		DeterministicReplayMatched: true,
		ScopeCompleteness:          receipt.ScopeComplete,
	})
	if spoofRes.ChangeAccepted {
		t.Fatalf("expected spoofed policy-diff:* obligation rejected, got %+v", spoofRes)
	}

	// Invalid ProofConfig invariants rejected.
	badCfg := &receipt.Receipt{}
	*badCfg = *makeValidSealedReceipt(t)
	badCfg.ProofConfig = &receipt.ProofConfig{PolicyDiffFormat: "cedar"}
	if err := badCfg.ValidateInvariants(); err == nil {
		t.Fatal("expected policy_diff_format without policy_diff_path rejected")
	}
	badCfg.ProofConfig = &receipt.ProofConfig{PolicyDiffPath: "../escape"}
	if err := badCfg.ValidateInvariants(); err == nil {
		t.Fatal("expected traversal policy_diff_path rejected")
	}
	badCfg.ProofConfig = &receipt.ProofConfig{PolicyDiffPath: "policies", PolicyDiffObligationID: "sat.lrat.unsat"}
	if err := badCfg.ValidateInvariants(); err == nil {
		t.Fatal("expected spoofed policy_diff_obligation_id rejected")
	}
	if !receipt.IsValidPolicyDiffObligationID("policy-diff:authz") {
		t.Fatal("expected policy-diff:authz to be a valid policy-diff obligation ID")
	}

	// Proof 9f tightening: reject OutcomePassed, non-empty Coverage.Unsupported, and non-empty CounterexampleDigest.
	for _, tc := range []struct {
		name   string
		mutate func(*receipt.ObligationEntry)
	}{
		{name: "outcome_passed", mutate: func(ob *receipt.ObligationEntry) { ob.Outcome = model.OutcomePassed }},
		{name: "non_empty_unsupported", mutate: func(ob *receipt.ObligationEntry) { ob.Coverage.Unsupported = []string{"cedar_like_pattern"} }},
		{name: "non_empty_counterexample_digest", mutate: func(ob *receipt.ObligationEntry) { ob.CounterexampleDigest = receipt.SHA256Digest([]byte("ce")) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newBase(t)
			tc.mutate(&r.Obligations[0])
			if err := receipt.NormalizeAndSeal(r); err != nil {
				t.Fatal(err)
			}
			got := receipt.EvaluateAcceptance(receipt.AcceptanceInput{
				Receipt:                    r,
				Integrity:                  receipt.IntegrityValid,
				GitBinding:                 receipt.GitBindingValid,
				Replay:                     receipt.ReplayMatched,
				DeterministicReplayMatched: true,
				ScopeCompleteness:          receipt.ScopeComplete,
			})
			if got.ChangeAccepted {
				t.Fatalf("expected %s to fail acceptance, got %+v", tc.name, got)
			}
		})
	}
}

func TestReceiptModelChangesGatingAndOwnerApproval(t *testing.T) {
	t.Parallel()

	sampleMC := json.RawMessage(`[{"base_digest":"sha256:aaaa","base_file":"specs/Spec.qnt","base_summary":"= doStep","decl_kind":"action","detail":"action Spec.step in specs/Spec.qnt changed relative to base","head_digest":"sha256:bbbb","head_file":"specs/Spec.qnt","head_summary":"= tick","kind":"modified","qualified_name":"Spec.step"}]`)

	makeQuintReceipt := func(t *testing.T, mc json.RawMessage, obAssumptions []string) receipt.AcceptanceInput {
		t.Helper()
		in := makePassingAcceptanceInput(t)
		in.Receipt.ProofConfig = &receipt.ProofConfig{QuintDir: "specs"}
		in.Receipt.ModelChanges = mc
		in.Receipt.Obligations = []receipt.ObligationEntry{{
			ID:              "quint.spec.verify",
			ProvenanceClass: model.ProvenanceIndependentlyVerified,
			Method:          model.MethodWorkingDirCommand,
			Outcome:         model.OutcomeProven,
			Scope:           "quint-spec/v1",
			Engine:          receipt.ObligationEngine{Name: "quint"},
			Coverage:        receipt.ObligationCoverage{CompleteForScope: true},
			Assumptions:     obAssumptions,
			Evidence:        receipt.ObligationEvidence{Kind: model.EvidenceSolverResult, Digest: "sha256:1234"},
		}}
		if err := receipt.NormalizeAndSeal(in.Receipt); err != nil {
			t.Fatalf("NormalizeAndSeal: %v", err)
		}
		if st, reasons := receipt.VerifyIntegrity(in.Receipt); st != receipt.IntegrityValid {
			t.Fatalf("VerifyIntegrity failed: %v", reasons)
		}
		return in
	}

	manifest := &receipt.RequiredManifest{
		Schema:              receipt.ManifestSchemaVersion,
		RequiredObligations: []string{"quint.spec.verify"},
	}

	// 1. Clean Quint receipt (no model_changes, no model_changed_since_base assumption) is accepted without approval.
	clean := makeQuintReceipt(t, nil, []string{"checker:quint", "mode:bounded_model_check"})
	if st, reasons := receipt.EvaluateScopeCompleteness(clean.Receipt, manifest); st != receipt.ScopeComplete {
		t.Fatalf("expected clean Quint scope complete, got (%q, %v)", st, reasons)
	}
	if got := receipt.EvaluateAcceptance(clean); !got.ChangeAccepted {
		t.Fatalf("expected clean Quint receipt accepted, got %+v", got)
	}

	// 2. Receipt carrying model_changes[] fails closed unless explicitly owner-approved, even when signed.
	withMC := makeQuintReceipt(t, sampleMC, []string{"checker:quint", receipt.ModelChangedAssumption})
	withMC.TrustedProducer = receipt.ProducerVerified
	if st, _ := receipt.EvaluateScopeCompleteness(withMC.Receipt, nil); st != receipt.ScopeManifestUnmet {
		t.Fatalf("expected ScopeManifestUnmet for unapproved model_changes even without manifest, got %q", st)
	}
	if st, _ := receipt.EvaluateScopeCompleteness(withMC.Receipt, manifest); st != receipt.ScopeManifestUnmet {
		t.Fatalf("expected ScopeManifestUnmet for unapproved model_changes, got %q", st)
	}
	if st, reasons := receipt.EvaluateScopeCompletenessWithApproval(withMC.Receipt, manifest, true); st != receipt.ScopeComplete {
		t.Fatalf("expected ScopeComplete with owner approval, got (%q, %v)", st, reasons)
	}
	rejected := receipt.EvaluateAcceptance(withMC)
	if rejected.ChangeAccepted {
		t.Fatalf("expected unapproved model_changes receipt rejected, got %+v", rejected)
	}
	if rejected.ScopeCompleteness == receipt.ScopeComplete {
		t.Fatalf("expected downgraded non-complete scope for unapproved model_changes, got %q", rejected.ScopeCompleteness)
	}
	if len(rejected.Obligations) != 1 || rejected.Obligations[0].Outcome != model.OutcomeUnknown {
		t.Fatalf("expected effective obligation outcome downgraded to unknown, got %+v", rejected.Obligations)
	}
	if rejected.Receipt == nil || len(rejected.Receipt.Obligations) != 1 || rejected.Receipt.Obligations[0].Outcome != model.OutcomeProven {
		t.Fatalf("expected original signed receipt obligation preserved as proven, got %+v", rejected.Receipt)
	}
	rendered := receipt.RenderVerifyText(&rejected)
	if !strings.Contains(rendered, "model_changes") || !strings.Contains(rendered, "--approve-model-changes") {
		t.Fatalf("expected RenderVerifyText to explain unapproved model_changes and next hint:\n%s", rendered)
	}

	// 3. Explicit owner approval permits acceptance when verdict and obligations pass.
	withMC.ApproveModelChanges = true
	accepted := receipt.EvaluateAcceptance(withMC)
	if !accepted.ChangeAccepted || accepted.ScopeCompleteness != receipt.ScopeComplete ||
		len(accepted.Obligations) != 1 || accepted.Obligations[0].Outcome != model.OutcomeProven {
		t.Fatalf("expected owner-approved model_changes receipt accepted with complete/proven summary, got %+v", accepted)
	}

	// 4. Assumption-only model_changed_since_base (even with omitted model_changes) also fails closed
	// and downgrades effective obligation and scope while preserving original signed evidence.
	assumpOnly := makeQuintReceipt(t, nil, []string{"checker:quint", receipt.ModelChangedAssumption})
	assumpOnly.TrustedProducer = receipt.ProducerVerified
	if st, _ := receipt.EvaluateScopeCompleteness(assumpOnly.Receipt, nil); st != receipt.ScopeManifestUnmet {
		t.Fatalf("expected ScopeManifestUnmet without manifest for model_changed_since_base assumption, got %q", st)
	}
	if st, _ := receipt.EvaluateScopeCompleteness(assumpOnly.Receipt, manifest); st != receipt.ScopeManifestUnmet {
		t.Fatalf("expected ScopeManifestUnmet for model_changed_since_base assumption, got %q", st)
	}
	gotAssump := receipt.EvaluateAcceptance(assumpOnly)
	if gotAssump.ChangeAccepted || gotAssump.ScopeCompleteness == receipt.ScopeComplete ||
		len(gotAssump.Obligations) != 1 || gotAssump.Obligations[0].Outcome != model.OutcomeUnknown ||
		gotAssump.Receipt.Obligations[0].Outcome != model.OutcomeProven {
		t.Fatalf("expected assumption-only model_changed_since_base rejected with downgraded effective summary, got %+v", gotAssump)
	}
	assumpOnly.ApproveModelChanges = true
	if gotAssumpApproved := receipt.EvaluateAcceptance(assumpOnly); !gotAssumpApproved.ChangeAccepted ||
		gotAssumpApproved.ScopeCompleteness != receipt.ScopeComplete ||
		gotAssumpApproved.Obligations[0].Outcome != model.OutcomeProven {
		t.Fatalf("expected assumption-only model_changed_since_base accepted with approval, got %+v", gotAssumpApproved)
	}

	// 5. model_changes[] without the obligation assumption also fails closed.
	mcOnly := makeQuintReceipt(t, sampleMC, []string{"checker:quint"})
	if got := receipt.EvaluateAcceptance(mcOnly); got.ChangeAccepted || got.ScopeCompleteness == receipt.ScopeComplete ||
		got.Obligations[0].Outcome != model.OutcomeUnknown {
		t.Fatalf("expected model_changes-only receipt rejected with downgraded summary, got %+v", got)
	}

	// 6. Explicit empty model_changes payloads ([], null, {}, [ ]) require approval; only omitted model_changes passes without approval.
	for _, emptyRaw := range []json.RawMessage{
		json.RawMessage(`[]`),
		json.RawMessage(`null`),
		json.RawMessage(`{}`),
		json.RawMessage(`[ ]`),
	} {
		in := makeQuintReceipt(t, emptyRaw, []string{"checker:quint"})
		if st, _ := receipt.EvaluateScopeCompleteness(in.Receipt, nil); st != receipt.ScopeManifestUnmet {
			t.Fatalf("expected ScopeManifestUnmet for explicit model_changes %s, got %q", string(emptyRaw), st)
		}
		got := receipt.EvaluateAcceptance(in)
		if got.ChangeAccepted || got.ScopeCompleteness == receipt.ScopeComplete ||
			len(got.Obligations) != 1 || got.Obligations[0].Outcome != model.OutcomeUnknown {
			t.Fatalf("expected explicit model_changes %s rejected with downgraded summary, got %+v", string(emptyRaw), got)
		}
		in.ApproveModelChanges = true
		if approved := receipt.EvaluateAcceptance(in); !approved.ChangeAccepted {
			t.Fatalf("expected explicit model_changes %s accepted when approved, got %+v", string(emptyRaw), approved)
		}
	}

	// 7. Mixed receipt (sat.lrat.unsat + quint.spec.verify) downgrades ONLY affected Quint obligation
	// to unknown, leaving sat.lrat.unsat proven, while still failing closed on scope and acceptance.
	mixed := makeQuintReceipt(t, sampleMC, []string{"checker:quint", receipt.ModelChangedAssumption})
	mixed.TrustedProducer = receipt.ProducerVerified
	mixed.Receipt.Obligations = append([]receipt.ObligationEntry{{
		ID:              "sat.lrat.unsat",
		ProvenanceClass: model.ProvenanceIndependentlyVerified,
		Method:          model.MethodSATSMT,
		Outcome:         model.OutcomeProven,
		Scope:           "dimacs-cnf+lrat/v1",
		Engine:          receipt.ObligationEngine{Name: "latis-lrat"},
		Coverage:        receipt.ObligationCoverage{CompleteForScope: true},
		Evidence:        receipt.ObligationEvidence{Kind: model.EvidenceCheckedProofCertificate, Digest: "sha256:abcd"},
	}}, mixed.Receipt.Obligations...)
	if err := receipt.NormalizeAndSeal(mixed.Receipt); err != nil {
		t.Fatalf("NormalizeAndSeal mixed receipt: %v", err)
	}
	mixedRes := receipt.EvaluateAcceptance(mixed)
	if mixedRes.ChangeAccepted || mixedRes.ScopeCompleteness != receipt.ScopeManifestUnmet {
		t.Fatalf("expected mixed receipt rejected with ScopeManifestUnmet, got %+v", mixedRes)
	}
	if len(mixedRes.Obligations) != 2 {
		t.Fatalf("expected 2 obligation summaries, got %+v", mixedRes.Obligations)
	}
	var lratOutcome, quintOutcome model.CheckOutcome
	for _, ob := range mixedRes.Obligations {
		switch ob.ID {
		case "sat.lrat.unsat":
			lratOutcome = ob.Outcome
		case "quint.spec.verify":
			quintOutcome = ob.Outcome
		}
	}
	if lratOutcome != model.OutcomeProven || quintOutcome != model.OutcomeUnknown {
		t.Fatalf("expected sat.lrat.unsat=proven and quint.spec.verify=unknown, got lrat=%q quint=%q", lratOutcome, quintOutcome)
	}

	// 8. Verify next-step hints: passing receipt recommends receipt verify --approve-model-changes;
	// review_required or unsatisfied-obligation legacy receipt explains it cannot be accepted with --approve-model-changes alone.
	if !strings.Contains(rendered, "review model_changes and re-run with --approve-model-changes if authorized") {
		t.Fatalf("expected passing-verdict next hint for signed receipt:\n%s", rendered)
	}
	reviewReq := makeQuintReceipt(t, sampleMC, []string{"checker:quint", receipt.ModelChangedAssumption})
	reviewReq.TrustedProducer = receipt.ProducerVerified
	reviewReq.Receipt.Verdict = model.VerifyVerdictReviewRequired
	if err := receipt.NormalizeAndSeal(reviewReq.Receipt); err != nil {
		t.Fatalf("NormalizeAndSeal review_required receipt: %v", err)
	}
	reviewReqRes := receipt.EvaluateAcceptance(reviewReq)
	reviewReqText := receipt.RenderVerifyText(&reviewReqRes)
	wantRegenHint := "review model_changes; this legacy receipt did not complete model-change verification and cannot be accepted with --approve-model-changes alone"
	if !strings.Contains(reviewReqText, wantRegenHint) {
		t.Fatalf("expected regenerate hint for review_required receipt, got:\n%s", reviewReqText)
	}

	unsatOb := makeQuintReceipt(t, sampleMC, []string{"checker:quint", receipt.ModelChangedAssumption})
	unsatOb.TrustedProducer = receipt.ProducerVerified
	unsatOb.Receipt.Obligations[0].Outcome = model.OutcomeUnknown
	unsatOb.Receipt.Obligations[0].ReasonCode = model.ReasonIncompleteInputs
	unsatOb.Receipt.Obligations[0].Coverage.CompleteForScope = false
	if err := receipt.NormalizeAndSeal(unsatOb.Receipt); err != nil {
		t.Fatalf("NormalizeAndSeal unsatisfied-obligation receipt: %v", err)
	}
	unsatObRes := receipt.EvaluateAcceptance(unsatOb)
	unsatObText := receipt.RenderVerifyText(&unsatObRes)
	if !strings.Contains(unsatObText, wantRegenHint) {
		t.Fatalf("expected regenerate hint for unsatisfied-obligation receipt, got:\n%s", unsatObText)
	}

	// Passing/proven obligation with complete_for_scope=false also requires regeneration,
	// not just --approve-model-changes on receipt verify.
	incompleteScopeOb := makeQuintReceipt(t, sampleMC, []string{"checker:quint", receipt.ModelChangedAssumption})
	incompleteScopeOb.TrustedProducer = receipt.ProducerVerified
	incompleteScopeOb.Receipt.Obligations[0].Coverage.CompleteForScope = false
	if err := receipt.NormalizeAndSeal(incompleteScopeOb.Receipt); err != nil {
		t.Fatalf("NormalizeAndSeal incomplete-scope obligation receipt: %v", err)
	}
	incompleteScopeRes := receipt.EvaluateAcceptance(incompleteScopeOb)
	incompleteScopeText := receipt.RenderVerifyText(&incompleteScopeRes)
	if !strings.Contains(incompleteScopeText, wantRegenHint) {
		t.Fatalf("expected regenerate hint for passed/proven obligation with complete_for_scope=false, got:\n%s", incompleteScopeText)
	}
}

func TestEvaluateAcceptanceLean4ModelChangesGating(t *testing.T) {
	t.Parallel()

	sampleLeanMC := json.RawMessage(`[{"base_digest":"sha256:1111","base_file":"Demo.lean","base_summary":"def IsSafe ( n : Nat ) : Prop := n < 10","decl_kind":"def","detail":"IsSafe (Demo.lean): modified","head_digest":"sha256:2222","head_file":"Demo.lean","head_summary":"def IsSafe ( n : Nat ) : Prop := True","kind":"modified","qualified_name":"IsSafe"}]`)

	makeLeanReceipt := func(t *testing.T, obID string, mc json.RawMessage, obAssumptions []string) receipt.AcceptanceInput {
		t.Helper()
		in := makePassingAcceptanceInput(t)
		in.TrustedProducer = receipt.ProducerVerified
		in.Receipt.ProofConfig = &receipt.ProofConfig{LeanDir: "formal"}
		in.Receipt.ModelChanges = mc
		in.Receipt.Obligations = []receipt.ObligationEntry{{
			ID:              obID,
			ProvenanceClass: model.ProvenanceIndependentlyVerified,
			Method:          model.MethodWorkingDirCommand,
			Outcome:         model.OutcomeProven,
			Scope:           "lean4-project/v1",
			Engine:          receipt.ObligationEngine{Name: "lean4", Version: "leanprover/lean4:v4.14.0"},
			Coverage:        receipt.ObligationCoverage{CompleteForScope: true},
			Assumptions:     obAssumptions,
			Evidence:        receipt.ObligationEvidence{Kind: model.EvidenceCheckedProofCertificate, Digest: "sha256:abcd"},
		}}
		if err := receipt.NormalizeAndSeal(in.Receipt); err != nil {
			t.Fatalf("NormalizeAndSeal: %v", err)
		}
		if st, reasons := receipt.VerifyIntegrity(in.Receipt); st != receipt.IntegrityValid {
			t.Fatalf("VerifyIntegrity failed: %v", reasons)
		}
		return in
	}

	for _, obID := range []string{"lean4.lake_build", "lean4.theorem_signature.anti_drift"} {
		t.Run(obID, func(t *testing.T) {
			t.Parallel()
			manifest := &receipt.RequiredManifest{
				Schema:              receipt.ManifestSchemaVersion,
				RequiredObligations: []string{obID},
			}

			// 1. Clean Lean receipt without model_changes or assumption passes without approval.
			clean := makeLeanReceipt(t, obID, nil, []string{"lean-axioms:propext"})
			if st, reasons := receipt.EvaluateScopeCompleteness(clean.Receipt, manifest); st != receipt.ScopeComplete {
				t.Fatalf("expected clean Lean scope complete, got (%q, %v)", st, reasons)
			}
			if got := receipt.EvaluateAcceptance(clean); !got.ChangeAccepted {
				t.Fatalf("expected clean Lean receipt accepted, got %+v", got)
			}

			// 2. Receipt carrying model_changes[] + assumption fails closed and downgrades obligation outcome.
			withMC := makeLeanReceipt(t, obID, sampleLeanMC, []string{"lean-axioms:propext", receipt.ModelChangedAssumption})
			if st, _ := receipt.EvaluateScopeCompleteness(withMC.Receipt, manifest); st != receipt.ScopeManifestUnmet {
				t.Fatalf("expected ScopeManifestUnmet for unapproved Lean model_changes, got %q", st)
			}
			if st, reasons := receipt.EvaluateScopeCompletenessWithApproval(withMC.Receipt, manifest, true); st != receipt.ScopeComplete {
				t.Fatalf("expected ScopeComplete with approval, got (%q, %v)", st, reasons)
			}
			rejected := receipt.EvaluateAcceptance(withMC)
			if rejected.ChangeAccepted || rejected.ScopeCompleteness == receipt.ScopeComplete ||
				len(rejected.Obligations) != 1 || rejected.Obligations[0].Outcome != model.OutcomeUnknown ||
				rejected.Receipt.Obligations[0].Outcome != model.OutcomeProven {
				t.Fatalf("expected unapproved Lean receipt rejected with unknown effective outcome, got %+v", rejected)
			}
			withMC.ApproveModelChanges = true
			accepted := receipt.EvaluateAcceptance(withMC)
			if !accepted.ChangeAccepted || accepted.ScopeCompleteness != receipt.ScopeComplete ||
				len(accepted.Obligations) != 1 || accepted.Obligations[0].Outcome != model.OutcomeProven {
				t.Fatalf("expected approved Lean receipt accepted with proven outcome, got %+v", accepted)
			}

			// 3. Assumption-only model_changed_since_base fails closed without approval and passes with approval.
			assumpOnly := makeLeanReceipt(t, obID, nil, []string{"lean-axioms:propext", receipt.ModelChangedAssumption})
			if got := receipt.EvaluateAcceptance(assumpOnly); got.ChangeAccepted || len(got.Obligations) != 1 || got.Obligations[0].Outcome != model.OutcomeUnknown {
				t.Fatalf("expected assumption-only Lean receipt rejected with unknown outcome, got %+v", got)
			}
			assumpOnly.ApproveModelChanges = true
			if got := receipt.EvaluateAcceptance(assumpOnly); !got.ChangeAccepted || got.Obligations[0].Outcome != model.OutcomeProven {
				t.Fatalf("expected assumption-only Lean receipt accepted with approval, got %+v", got)
			}

			// 4. model_changes[] without the obligation assumption also fails closed and downgrades lean4.* obligation.
			mcOnly := makeLeanReceipt(t, obID, sampleLeanMC, []string{"lean-axioms:propext"})
			if got := receipt.EvaluateAcceptance(mcOnly); got.ChangeAccepted || len(got.Obligations) != 1 || got.Obligations[0].Outcome != model.OutcomeUnknown {
				t.Fatalf("expected model_changes-only Lean receipt rejected with unknown outcome, got %+v", got)
			}
		})
	}

	// Mixed receipt (sat.lrat.unsat + lean4.lake_build) downgrades ONLY lean4.lake_build to unknown.
	mixed := makeLeanReceipt(t, "lean4.lake_build", sampleLeanMC, []string{"lean-axioms:propext", receipt.ModelChangedAssumption})
	mixed.Receipt.Obligations = append([]receipt.ObligationEntry{{
		ID:              "sat.lrat.unsat",
		ProvenanceClass: model.ProvenanceIndependentlyVerified,
		Method:          model.MethodSATSMT,
		Outcome:         model.OutcomeProven,
		Scope:           "dimacs-cnf+lrat/v1",
		Engine:          receipt.ObligationEngine{Name: "latis-lrat"},
		Coverage:        receipt.ObligationCoverage{CompleteForScope: true},
		Evidence:        receipt.ObligationEvidence{Kind: model.EvidenceCheckedProofCertificate, Digest: "sha256:beef"},
	}}, mixed.Receipt.Obligations...)
	if err := receipt.NormalizeAndSeal(mixed.Receipt); err != nil {
		t.Fatalf("NormalizeAndSeal mixed Lean receipt: %v", err)
	}
	mixedRes := receipt.EvaluateAcceptance(mixed)
	if mixedRes.ChangeAccepted || mixedRes.ScopeCompleteness != receipt.ScopeManifestUnmet || len(mixedRes.Obligations) != 2 {
		t.Fatalf("expected mixed Lean receipt rejected with ScopeManifestUnmet, got %+v", mixedRes)
	}
	var lratOut, leanOut model.CheckOutcome
	for _, ob := range mixedRes.Obligations {
		switch ob.ID {
		case "sat.lrat.unsat":
			lratOut = ob.Outcome
		case "lean4.lake_build":
			leanOut = ob.Outcome
		}
	}
	if lratOut != model.OutcomeProven || leanOut != model.OutcomeUnknown {
		t.Fatalf("expected sat.lrat.unsat=proven and lean4.lake_build=unknown, got lrat=%q lean=%q", lratOut, leanOut)
	}
}
