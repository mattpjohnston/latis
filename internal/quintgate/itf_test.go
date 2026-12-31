package quintgate_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/quintgate"
	"github.com/mattpjohnston/latis/internal/receipt"
)

func extractOutITFPath(args []string) string {
	for _, a := range args {
		if p, ok := strings.CutPrefix(a, "--out-itf="); ok {
			return p
		}
	}
	return ""
}

func TestParseITFTraceValueNormalizationAndDeltas(t *testing.T) {
	t.Parallel()

	raw := []byte(`{
  "#meta": {
    "format": "ITF",
    "description": "synthetic test trace"
  },
  "vars": ["z", "s", "m", "tup", "big", "huge", "plain", "fn", "rec", "lst", "gone", "x", "X"],
  "states": [
    {
      "#meta": {"index": 0, "action": "init"},
      "s": {"#set": [{"#bigint": "2"}, {"#bigint": "1"}]},
      "m": {"#map": [["b", {"#bigint": "2"}], ["a", {"#bigint": "1"}]]},
      "tup": {"#tup": [{"#bigint": "1"}, "first"]},
      "big": {"#bigint": "9007199254740991"},
      "huge": {"#bigint": "999999999999999999999999999999"},
      "plain": 100,
      "fn": {"#unserializable": "opaque_fn"},
      "rec": {"b": true, "a": {"#bigint": "-0"}},
      "lst": [{"#bigint": "-9007199254740991"}, "ok"],
      "gone": "bye",
      "x": 1,
      "X": 2,
      "z": {"#bigint": "-9007199254740992"}
    },
    {
      "#meta": {"index": 1},
      "mbt::actionTaken": "reorder_only",
      "s": {"#set": [{"#bigint": "1"}, {"#bigint": "2"}]},
      "m": {"#map": [["a", {"#bigint": "1"}], ["b", {"#bigint": "2"}]]},
      "tup": {"#tup": [{"#bigint": "1"}, "first"]},
      "big": {"#bigint": "9007199254740991"},
      "huge": {"#bigint": "999999999999999999999999999999"},
      "plain": 1e2,
      "fn": {"#unserializable": "opaque_fn"},
      "rec": {"a": {"#bigint": "0"}, "b": true},
      "lst": [{"#bigint": "-9007199254740991"}, "ok"],
      "gone": "bye",
      "x": 1,
      "X": 2,
      "z": {"#bigint": "-9007199254740992"}
    },
    {
      "#meta": {"index": 2, "action": "mutate"},
      "s": {"#set": [{"#bigint": "1"}, {"#bigint": "2"}]},
      "m": {"#map": [["a", {"#bigint": "1"}], ["b", {"#bigint": "2"}]]},
      "tup": {"#tup": ["first", {"#bigint": "1"}]},
      "big": {"#bigint": "9007199254740992"},
      "huge": {"#bigint": "999999999999999999999999999999"},
      "plain": 3.25,
      "fn": {"#unserializable": "opaque_fn"},
      "rec": {"a": {"#bigint": "0"}, "b": true},
      "lst": [{"#bigint": "-9007199254740991"}, "ok"],
      "x": 1,
      "X": 2,
      "z": {"#bigint": "-9007199254740992"},
      "added": {"#set": []}
    }
  ]
}`)

	trace, err := quintgate.ParseITFTrace(raw)
	if err != nil {
		t.Fatalf("ParseITFTrace failed: %v", err)
	}
	if trace.Format != "ITF" || trace.StepCount != 3 || len(trace.Steps) != 3 || trace.Truncated {
		t.Fatalf("unexpected trace header: %+v", trace)
	}

	step0 := trace.Steps[0]
	if step0.Index != 0 || step0.Action != "init" || step0.Changes != nil || step0.Removed != nil {
		t.Fatalf("unexpected step 0 metadata: %+v", step0)
	}
	if _, hasMeta := step0.State["#meta"]; hasMeta {
		t.Fatalf("step 0 leaked #meta into State: %+v", step0.State)
	}
	if got, ok := step0.State["big"].(int64); !ok || got != 9007199254740991 {
		t.Fatalf("expected max safe int64 for big, got %T(%v)", step0.State["big"], step0.State["big"])
	}
	if !reflect.DeepEqual(step0.State["z"], map[string]any{"#bigint": "-9007199254740992"}) {
		t.Fatalf("expected #bigint wrapper for out-of-range negative bigint, got %#v", step0.State["z"])
	}
	if !reflect.DeepEqual(step0.State["huge"], map[string]any{"#bigint": "999999999999999999999999999999"}) {
		t.Fatalf("expected #bigint wrapper for >64-bit bigint, got %#v", step0.State["huge"])
	}
	if got, ok := step0.State["plain"].(int64); !ok || got != 100 {
		t.Fatalf("expected int64(100) for plain, got %T(%v)", step0.State["plain"], step0.State["plain"])
	}
	if step0.State["x"] != int64(1) || step0.State["X"] != int64(2) {
		t.Fatalf("case-distinct Quint variables not preserved: x=%v X=%v", step0.State["x"], step0.State["X"])
	}
	// Set and Map must be canonically sorted.
	wantSet := map[string]any{"#set": []any{int64(1), int64(2)}}
	if !reflect.DeepEqual(step0.State["s"], wantSet) {
		t.Fatalf("normalized #set mismatch:\n got: %#v\nwant: %#v", step0.State["s"], wantSet)
	}
	wantMap := map[string]any{"#map": []any{[]any{"a", int64(1)}, []any{"b", int64(2)}}}
	if !reflect.DeepEqual(step0.State["m"], wantMap) {
		t.Fatalf("normalized #map mismatch:\n got: %#v\nwant: %#v", step0.State["m"], wantMap)
	}
	wantRec := map[string]any{"a": int64(0), "b": true}
	if !reflect.DeepEqual(step0.State["rec"], wantRec) {
		t.Fatalf("normalized record mismatch:\n got: %#v\nwant: %#v", step0.State["rec"], wantRec)
	}

	// Step 1: reordered #set/#map, -0 vs 0, and 1e2 vs 100 must NOT cause spurious deltas;
	// only the newly added mbt::actionTaken key should appear in Changes.
	step1 := trace.Steps[1]
	if step1.Index != 1 || step1.Action != "reorder_only" || step1.State != nil || len(step1.Removed) != 0 {
		t.Fatalf("unexpected step 1: %+v", step1)
	}
	wantStep1Changes := map[string]any{"mbt::actionTaken": "reorder_only"}
	if !reflect.DeepEqual(step1.Changes, wantStep1Changes) {
		t.Fatalf("step 1 should only change mbt::actionTaken (no spurious #set/#map/1e2 deltas):\n got: %#v\nwant: %#v", step1.Changes, wantStep1Changes)
	}

	// Step 2: tuple order change, bigint crossing safe-int boundary, float change, added key, removed keys.
	step2 := trace.Steps[2]
	if step2.Index != 2 || step2.Action != "mutate" || step2.State != nil {
		t.Fatalf("unexpected step 2: %+v", step2)
	}
	wantRemoved := []string{"gone", "mbt::actionTaken"}
	if !slices.Equal(step2.Removed, wantRemoved) {
		t.Fatalf("step 2 removed = %v, want %v", step2.Removed, wantRemoved)
	}
	if len(step2.Changes) != 4 {
		t.Fatalf("expected 4 changed keys in step 2 (added, big, plain, tup), got %#v", step2.Changes)
	}
	if !reflect.DeepEqual(step2.Changes["big"], map[string]any{"#bigint": "9007199254740992"}) {
		t.Fatalf("expected #bigint wrapper for 9007199254740992, got %#v", step2.Changes["big"])
	}
	if _, ok := step2.Changes["plain"].(json.Number); !ok {
		t.Fatalf("expected json.Number for 3.25, got %T(%v)", step2.Changes["plain"], step2.Changes["plain"])
	}
	wantTup := map[string]any{"#tup": []any{"first", int64(1)}}
	if !reflect.DeepEqual(step2.Changes["tup"], wantTup) {
		t.Fatalf("expected order-preserving #tup change, got %#v", step2.Changes["tup"])
	}
	if _, err := receipt.CanonicalJSON(trace); err != nil {
		t.Fatalf("CanonicalJSON(trace) failed: %v", err)
	}
}

func TestParseITFTraceIdenticalConsecutiveStatesAndDefaultIndex(t *testing.T) {
	t.Parallel()

	raw := []byte(`{
  "states": [
    {"s": {"#set": [2, 1]}, "m": {"#map": [[2, "b"], [1, "a"]]}},
    {"s": {"#set": [1, 2]}, "m": {"#map": [[1, "a"], [2, "b"]]}}
  ]
}`)
	trace, err := quintgate.ParseITFTrace(raw)
	if err != nil {
		t.Fatalf("ParseITFTrace: %v", err)
	}
	if trace.StepCount != 2 || trace.Steps[0].Index != 0 || trace.Steps[1].Index != 1 {
		t.Fatalf("unexpected default indices: %+v", trace.Steps)
	}
	if trace.Steps[1].Changes != nil || trace.Steps[1].Removed != nil {
		t.Fatalf("expected empty delta on reordered identical set/map, got %+v", trace.Steps[1])
	}
	text := quintgate.FormatDeltaTraceText(trace)
	if !strings.Contains(text, "State 1 (no state changes)") {
		t.Fatalf("expected '(no state changes)' line in formatted text:\n%s", text)
	}
}

func TestParseITFTraceRejectsInvalidInputs(t *testing.T) {
	t.Parallel()

	// Build oversized (> MaxITFBytes), > maxITFStates (1025), > maxITFFieldsPerState (513), and deep nesting (> 64).
	oversize := make([]byte, quintgate.MaxITFBytes+1)
	for i := range oversize {
		oversize[i] = ' '
	}

	var manyStates strings.Builder
	manyStates.WriteString(`{"states":[`)
	for i := range 1025 {
		if i > 0 {
			manyStates.WriteByte(',')
		}
		manyStates.WriteString(`{"x":1}`)
	}
	manyStates.WriteString(`]}`)

	var manyFields strings.Builder
	manyFields.WriteString(`{"states":[{`)
	for i := range 513 {
		if i > 0 {
			manyFields.WriteByte(',')
		}
		fmt.Fprintf(&manyFields, `"k%d":1`, i)
	}
	manyFields.WriteString(`}]}`)

	deepNest := `{"states":[{"x":` + strings.Repeat(`[`, 66) + `1` + strings.Repeat(`]`, 66) + `}]}`

	cases := []struct {
		name string
		raw  []byte
	}{
		{"empty", nil},
		{"whitespace_only", []byte("   \n\t ")},
		{"oversize", oversize},
		{"nul_byte", []byte("{\"states\":[{\"x\":1}]}\x00")},
		{"invalid_utf8", []byte{0xff, 0xfe, '{', '}'}},
		{"malformed_json", []byte(`{"states":[{"x":}]}`)},
		{"trailing_token", []byte(`{"states":[{"x":1}]} {}`)},
		{"top_level_array", []byte(`[{"x":1}]`)},
		{"duplicate_key_top", []byte(`{"states":[{"x":1}],"states":[{"x":2}]}`)},
		{"duplicate_key_state", []byte(`{"states":[{"x":1,"x":2}]}`)},
		{"duplicate_key_nested", []byte(`{"states":[{"r":{"a":1,"a":2}}]}`)},
		{"meta_not_object", []byte(`{"#meta":"ITF","states":[{"x":1}]}`)},
		{"meta_wrong_format", []byte(`{"#meta":{"format":"OTHER"},"states":[{"x":1}]}`)},
		{"meta_format_non_string", []byte(`{"#meta":{"format":1},"states":[{"x":1}]}`)},
		{"vars_not_array", []byte(`{"vars":"x","states":[{"x":1}]}`)},
		{"vars_non_string_elem", []byte(`{"vars":[1],"states":[{"x":1}]}`)},
		{"missing_states", []byte(`{"#meta":{"format":"ITF"}}`)},
		{"states_not_array", []byte(`{"states":{}}`)},
		{"empty_states", []byte(`{"states":[]}`)},
		{"too_many_states", []byte(manyStates.String())},
		{"state_not_object", []byte(`{"states":[1]}`)},
		{"state_meta_not_object", []byte(`{"states":[{"#meta":[]}]}`)},
		{"state_index_negative", []byte(`{"states":[{"#meta":{"index":-1},"x":1}]}`)},
		{"state_index_float", []byte(`{"states":[{"#meta":{"index":1.5},"x":1}]}`)},
		{"state_index_string", []byte(`{"states":[{"#meta":{"index":"0"},"x":1}]}`)},
		{"state_action_non_string", []byte(`{"states":[{"#meta":{"action":42},"x":1}]}`)},
		{"too_many_fields_per_state", []byte(manyFields.String())},
		{"deep_nesting", []byte(deepNest)},
		{"bigint_non_string", []byte(`{"states":[{"x":{"#bigint":1}}]}`)},
		{"bigint_leading_zero", []byte(`{"states":[{"x":{"#bigint":"01"}}]}`)},
		{"bigint_plus_sign", []byte(`{"states":[{"x":{"#bigint":"+1"}}]}`)},
		{"bigint_not_digits", []byte(`{"states":[{"x":{"#bigint":"12x"}}]}`)},
		{"bigint_multi_key_wrapper", []byte(`{"states":[{"x":{"#bigint":"1","extra":2}}]}`)},
		{"set_non_array", []byte(`{"states":[{"x":{"#set":{}}}]}`)},
		{"map_non_array", []byte(`{"states":[{"x":{"#map":{}}}]}`)},
		{"map_bad_entry_len", []byte(`{"states":[{"x":{"#map":[["k"]]}}]}`)},
		{"tup_non_array", []byte(`{"states":[{"x":{"#tup":"ab"}}]}`)},
		{"unserializable_non_string", []byte(`{"states":[{"x":{"#unserializable":123}}]}`)},
		{"non_finite_number", []byte(`{"states":[{"x":1e500}]}`)},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got, err := quintgate.ParseITFTrace(tc.raw); err == nil {
				t.Fatalf("ParseITFTrace(%s) unexpectedly succeeded: %+v", tc.name, got)
			}
		})
	}
}

func TestFormatDeltaTraceTextFormattingSanitizationAndTruncation(t *testing.T) {
	t.Parallel()

	if got := quintgate.FormatDeltaTraceText(nil); got != "" {
		t.Fatalf("expected empty string for nil trace, got %q", got)
	}

	raw := []byte(`{
  "#meta": {"format": "ITF"},
  "states": [
    {
      "#meta": {"index": 0, "action": "init\u001b[31m"},
      "s": {"#set": [{"#bigint": "2"}, {"#bigint": "1"}]},
      "m": {"#map": [["k", {"#bigint": "9"}]]},
      "t": {"#tup": [{"#bigint": "1"}, "hi\u202ebidi"]},
      "r": {"a": [1, 2], "b": {"#unserializable": "fn\u001b[0m"}},
      "dropMe": true
    },
    {
      "#meta": {"index": 1, "action": "step"},
      "s": {"#set": [{"#bigint": "1"}, {"#bigint": "2"}, {"#bigint": "3"}]},
      "m": {"#map": [["k", {"#bigint": "9"}]]},
      "t": {"#tup": [{"#bigint": "1"}, "hi\u202ebidi"]},
      "r": {"a": [1, 2], "b": {"#unserializable": "fn\u001b[0m"}}
    }
  ]
}`)
	trace, err := quintgate.ParseITFTrace(raw)
	if err != nil {
		t.Fatalf("ParseITFTrace: %v", err)
	}
	text := quintgate.FormatDeltaTraceText(trace)
	if strings.Contains(text, "\x1b") || strings.Contains(text, "\u202e") {
		t.Fatalf("FormatDeltaTraceText leaked raw ANSI or bidi control char:\n%q", text)
	}
	for _, want := range []string{
		"State 0 [init\\x1b[31m]:",
		`  m = Map("k" -> 9)`,
		`  r = {a: [1, 2], b: <unserializable: fn\x1b[0m>}`,
		`  s = Set(1, 2)`,
		`  t = (1, "hi\u202ebidi")`,
		"State 1 [step] (changed):",
		`  s = Set(1, 2, 3)`,
		"  dropMe = <removed>",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("FormatDeltaTraceText missing %q:\n%s", want, text)
		}
	}

	// Verify truncation cap at MaxBuildOutputBytes preserves valid UTF-8.
	huge := &quintgate.DeltaTrace{
		Format:    "ITF",
		StepCount: 1,
		Steps: []quintgate.ITFTraceStep{{
			Index: 0,
			State: map[string]any{"payload": strings.Repeat("é", quintgate.MaxBuildOutputBytes)},
		}},
	}
	trunc := quintgate.FormatDeltaTraceText(huge)
	if len(trunc) > quintgate.MaxBuildOutputBytes {
		t.Fatalf("FormatDeltaTraceText exceeded MaxBuildOutputBytes: %d > %d", len(trunc), quintgate.MaxBuildOutputBytes)
	}
	if !utf8.ValidString(trunc) || !strings.HasSuffix(trunc, "\n... (trace truncated)") {
		t.Fatalf("truncated output must be valid UTF-8 with truncation suffix, tail=%q", trunc[max(0, len(trunc)-40):])
	}
}

func TestVerifyProjectITFTraceClassificationAndRendering(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	writeFile(t, dir, "Spec.qnt", "module Spec {\n  var count: int\n  var tag: str\n  val safetyInv = count >= 0\n  temporal liveProp = always(count >= 0)\n  action init = all { count' = 0, tag' = \"ok\" }\n  action step = all { count' = count - 1, tag' = \"ok\" }\n}\n")

	validITF := []byte(`{
  "#meta": {"format": "ITF", "description": "Created by Apalache on Thu Dec 31 05:28:09 GMT 2026"},
  "vars": ["count", "tag"],
  "states": [
    {"#meta": {"index": 0}, "count": {"#bigint": "0"}, "tag": "ok"},
    {"#meta": {"index": 1}, "count": {"#bigint": "-1"}, "tag": "ok"}
  ]
}`)
	parsedValid, parseErr := quintgate.ParseITFTrace(validITF)
	if parseErr != nil {
		t.Fatalf("ParseITFTrace(validITF): %v", parseErr)
	}
	wantSHA, digErr := receipt.CanonicalDigest(parsedValid)
	if digErr != nil {
		t.Fatalf("CanonicalDigest(parsedValid): %v", digErr)
	}

	t.Run("valid ITF violation excludes Apalache startup logs and renders text+JSON", func(t *testing.T) {
		t.Parallel()
		var seenITFDir string
		res := quintgate.VerifyProject(t.Context(), quintgate.Options{
			ProjectDir: dir,
			Invariants: []string{"safetyInv"},
			MaxSteps:   5,
			LookPath:   func(string) (string, error) { return "/fake/quint", nil },
			ExecCmd: func(_ context.Context, _, _ string, args ...string) (string, error) {
				if args[0] != "verify" {
					return "typecheck ok", nil
				}
				itfPath := extractOutITFPath(args)
				seenITFDir = filepath.Dir(itfPath)
				if err := os.WriteFile(itfPath, validITF, 0o600); err != nil {
					t.Fatalf("write ITF: %v", err)
				}
				return "PASS #0: SanyParser\nStarting checker server on port 8822...\n[violation] Found an issue\n", errors.New("exit status 1")
			},
		})
		if res.Outcome != model.OutcomeDisproven || res.ReasonCode != model.ReasonCounterexampleFound {
			t.Fatalf("got (%s, %s, %q), want disproven/counterexample_found", res.Outcome, res.ReasonCode, res.Summary)
		}
		if res.Counterexample == nil || !res.Counterexample.ReproducibleInEvaluator {
			t.Fatalf("expected reproducible ITF counterexample, got %+v", res.Counterexample)
		}
		if res.Obligation.CounterexampleDigest == "" {
			t.Fatal("expected non-empty Obligation.CounterexampleDigest")
		}
		in := res.Counterexample.Input
		if in["trace_format"] != "itf" || in["trace_sha256"] != wantSHA || in["kind"] != "invariant_violation" || in["step_count"] != 2 {
			t.Fatalf("unexpected counterexample input metadata: %#v", in)
		}
		traceStr, _ := in["trace"].(string)
		if strings.Contains(traceStr, "SanyParser") || strings.Contains(traceStr, "8822") {
			t.Fatalf("ITF counterexample.input.trace leaked Apalache startup logs:\n%s", traceStr)
		}
		if !strings.Contains(traceStr, "State 0:\n  count = 0\n  tag = \"ok\"\nState 1 (changed):\n  count = -1") {
			t.Fatalf("unexpected ITF delta trace text:\n%s", traceStr)
		}
		if _, statErr := os.Stat(seenITFDir); !os.IsNotExist(statErr) {
			t.Fatalf("expected itfDir %q to be cleaned up, statErr=%v", seenITFDir, statErr)
		}

		// RenderText includes indented delta trace and sanitizes ANSI/control chars.
		rendered := quintgate.RenderText(res)
		if !strings.Contains(rendered, "  trace (ITF delta):\n    State 0:\n      count = 0") ||
			!strings.Contains(rendered, "    State 1 (changed):\n      count = -1") {
			t.Fatalf("RenderText missing indented ITF delta trace:\n%s", rendered)
		}

		// JSON round-trip preserves structured delta_trace and trace_sha256.
		encoded, err := json.Marshal(res)
		if err != nil {
			t.Fatalf("json.Marshal(Result): %v", err)
		}
		var roundTrip quintgate.Result
		if err := json.Unmarshal(encoded, &roundTrip); err != nil {
			t.Fatalf("json.Unmarshal(Result): %v", err)
		}
		if roundTrip.Counterexample == nil || roundTrip.Counterexample.Input["trace_format"] != "itf" || roundTrip.Counterexample.Input["trace_sha256"] != wantSHA {
			t.Fatalf("JSON round-trip lost ITF fields: %+v", roundTrip.Counterexample)
		}
	})

	t.Run("exit 0 with empty stdout and valid ITF still reports disproven", func(t *testing.T) {
		t.Parallel()
		res := quintgate.VerifyProject(t.Context(), quintgate.Options{
			ProjectDir: dir,
			Invariants: []string{"safetyInv"},
			LookPath:   func(string) (string, error) { return "/fake/quint", nil },
			ExecCmd: func(_ context.Context, _, _ string, args ...string) (string, error) {
				if args[0] == "verify" {
					if err := os.WriteFile(extractOutITFPath(args), validITF, 0o600); err != nil {
						t.Fatalf("write ITF: %v", err)
					}
					return "", nil
				}
				return "ok", nil
			},
		})
		if res.Outcome != model.OutcomeDisproven || res.ReasonCode != model.ReasonCounterexampleFound ||
			res.Counterexample == nil || !res.Counterexample.ReproducibleInEvaluator ||
			res.Counterexample.Input["trace_format"] != "itf" {
			t.Fatalf("expected exit-0 with valid ITF to fail closed as disproven, got %+v", res)
		}
	})

	t.Run("valid ITF with deadlock marker classifies kind=deadlock", func(t *testing.T) {
		t.Parallel()
		res := quintgate.VerifyProject(t.Context(), quintgate.Options{
			ProjectDir: dir,
			Invariants: []string{"safetyInv"},
			LookPath:   func(string) (string, error) { return "/fake/quint", nil },
			ExecCmd: func(_ context.Context, _, _ string, args ...string) (string, error) {
				if args[0] == "verify" {
					if err := os.WriteFile(extractOutITFPath(args), validITF, 0o600); err != nil {
						t.Fatalf("write ITF: %v", err)
					}
					return "Found a deadlock.\nerror: reached a deadlock\n", errors.New("exit status 1")
				}
				return "ok", nil
			},
		})
		if res.Outcome != model.OutcomeDisproven || res.Counterexample == nil ||
			res.Counterexample.Input["kind"] != "deadlock" ||
			res.Counterexample.Input["trace_format"] != "itf" ||
			res.Counterexample.HeadResult != "deadlock reached" {
			t.Fatalf("expected ITF deadlock counterexample, got %+v", res)
		}
	})

	t.Run("exit 0 with corrupt ITF fails closed as failed/certificate_invalid", func(t *testing.T) {
		t.Parallel()
		res := quintgate.VerifyProject(t.Context(), quintgate.Options{
			ProjectDir: dir,
			Invariants: []string{"safetyInv"},
			LookPath:   func(string) (string, error) { return "/fake/quint", nil },
			ExecCmd: func(_ context.Context, _, _ string, args ...string) (string, error) {
				if args[0] == "verify" {
					if err := os.WriteFile(extractOutITFPath(args), []byte(`{"states":[]}`), 0o600); err != nil {
						t.Fatalf("write corrupt ITF: %v", err)
					}
					return "[ok] No violation found", nil
				}
				return "ok", nil
			},
		})
		if res.Outcome != model.OutcomeFailed || res.ReasonCode != model.ReasonCertificateInvalid {
			t.Fatalf("expected failed/certificate_invalid for corrupt ITF on exit 0, got %+v", res)
		}
	})

	t.Run("oversize ITF on exit 0 fails closed as failed/certificate_invalid", func(t *testing.T) {
		t.Parallel()
		res := quintgate.VerifyProject(t.Context(), quintgate.Options{
			ProjectDir: dir,
			Invariants: []string{"safetyInv"},
			LookPath:   func(string) (string, error) { return "/fake/quint", nil },
			ExecCmd: func(_ context.Context, _, _ string, args ...string) (string, error) {
				if args[0] == "verify" {
					big := make([]byte, quintgate.MaxITFBytes+16)
					for i := range big {
						big[i] = ' '
					}
					if err := os.WriteFile(extractOutITFPath(args), big, 0o600); err != nil {
						t.Fatalf("write oversize ITF: %v", err)
					}
					return "", nil
				}
				return "ok", nil
			},
		})
		if res.Outcome != model.OutcomeFailed || res.ReasonCode != model.ReasonCertificateInvalid {
			t.Fatalf("expected failed/certificate_invalid for oversize ITF, got %+v", res)
		}
	})

	t.Run("symlink ITF fails closed as failed/certificate_invalid", func(t *testing.T) {
		t.Parallel()
		if runtime.GOOS == "windows" {
			t.Skip("symlink test requires POSIX")
		}
		outside := writeFile(t, t.TempDir(), "outside.itf.json", string(validITF))
		res := quintgate.VerifyProject(t.Context(), quintgate.Options{
			ProjectDir: dir,
			Invariants: []string{"safetyInv"},
			LookPath:   func(string) (string, error) { return "/fake/quint", nil },
			ExecCmd: func(_ context.Context, _, _ string, args ...string) (string, error) {
				if args[0] == "verify" {
					if err := os.Symlink(outside, extractOutITFPath(args)); err != nil {
						t.Fatalf("symlink ITF: %v", err)
					}
					return "", nil
				}
				return "ok", nil
			},
		})
		if res.Outcome != model.OutcomeFailed || res.ReasonCode != model.ReasonCertificateInvalid {
			t.Fatalf("expected failed/certificate_invalid for symlink ITF, got %+v", res)
		}
	})

	t.Run("corrupt ITF with console violation falls back to console trace with itf_error", func(t *testing.T) {
		t.Parallel()
		res := quintgate.VerifyProject(t.Context(), quintgate.Options{
			ProjectDir: dir,
			Invariants: []string{"safetyInv"},
			LookPath:   func(string) (string, error) { return "/fake/quint", nil },
			ExecCmd: func(_ context.Context, _, _ string, args ...string) (string, error) {
				if args[0] == "verify" {
					if err := os.WriteFile(extractOutITFPath(args), []byte(`not-json`), 0o600); err != nil {
						t.Fatalf("write corrupt ITF: %v", err)
					}
					return "[violation] Found an issue\nState 0: count = 0\nState 1: count = -1", errors.New("exit status 1")
				}
				return "ok", nil
			},
		})
		if res.Outcome != model.OutcomeDisproven || res.ReasonCode != model.ReasonCounterexampleFound || res.Counterexample == nil {
			t.Fatalf("expected disproven console fallback, got %+v", res)
		}
		if errMsg, _ := res.Counterexample.Input["itf_error"].(string); errMsg == "" {
			t.Fatalf("expected non-empty itf_error on console fallback, got %#v", res.Counterexample.Input)
		}
		if _, hasFormat := res.Counterexample.Input["trace_format"]; hasFormat {
			t.Fatalf("console fallback must not claim trace_format=itf: %#v", res.Counterexample.Input)
		}
	})

	t.Run("corrupt ITF with deadlock marker falls back to deadlock console trace with itf_error", func(t *testing.T) {
		t.Parallel()
		res := quintgate.VerifyProject(t.Context(), quintgate.Options{
			ProjectDir: dir,
			Invariants: []string{"safetyInv"},
			LookPath:   func(string) (string, error) { return "/fake/quint", nil },
			ExecCmd: func(_ context.Context, _, _ string, args ...string) (string, error) {
				if args[0] == "verify" {
					if err := os.WriteFile(extractOutITFPath(args), []byte(`{bad`), 0o600); err != nil {
						t.Fatalf("write corrupt ITF: %v", err)
					}
					return "[violation] Found a deadlock\nState 0: count = 0", errors.New("exit status 1")
				}
				return "ok", nil
			},
		})
		if res.Outcome != model.OutcomeDisproven || res.Counterexample == nil ||
			res.Counterexample.Input["kind"] != "deadlock" ||
			res.Counterexample.Input["itf_error"] == "" {
			t.Fatalf("expected deadlock console fallback with itf_error, got %+v", res)
		}
	})

	t.Run("exit 0 with empty stdout or bare NoError and no ITF fails closed as unknown", func(t *testing.T) {
		t.Parallel()
		for _, stdout := range []string{"", "The outcome is: NoError\n"} {
			res := quintgate.VerifyProject(t.Context(), quintgate.Options{
				ProjectDir: dir,
				Invariants: []string{"safetyInv"},
				LookPath:   func(string) (string, error) { return "/fake/quint", nil },
				ExecCmd: func(_ context.Context, _, _ string, args ...string) (string, error) {
					if args[0] == "verify" {
						return stdout, nil
					}
					return "ok", nil
				},
			})
			if res.Outcome != model.OutcomeUnknown || res.ReasonCode != model.ReasonIncompleteInputs {
				t.Fatalf("stdout=%q: expected unknown/incomplete_inputs, got %+v", stdout, res)
			}
		}
	})

	t.Run("TLC temporal console fallback without ITF works for pass and violation", func(t *testing.T) {
		t.Parallel()
		passRes := quintgate.VerifyProject(t.Context(), quintgate.Options{
			ProjectDir: dir,
			Invariants: []string{"liveProp"},
			LookPath:   func(string) (string, error) { return "/fake/quint", nil },
			ExecCmd: func(_ context.Context, _, _ string, args ...string) (string, error) {
				if args[0] == "verify" {
					if !slices.Contains(args, "--backend=tlc") {
						t.Fatalf("expected --backend=tlc for temporal property, got %v", args)
					}
					return "[ok] No violation found (15ms).", nil
				}
				return "ok", nil
			},
		})
		if passRes.Outcome != model.OutcomeProven {
			t.Fatalf("expected proven for TLC pass without ITF, got %+v", passRes)
		}

		failRes := quintgate.VerifyProject(t.Context(), quintgate.Options{
			ProjectDir: dir,
			Invariants: []string{"liveProp"},
			LookPath:   func(string) (string, error) { return "/fake/quint", nil },
			ExecCmd: func(_ context.Context, _, _ string, args ...string) (string, error) {
				if args[0] == "verify" {
					return "[violation] Property violated\nState 0: count = 0", errors.New("exit status 1")
				}
				return "ok", nil
			},
		})
		if failRes.Outcome != model.OutcomeDisproven || failRes.ReasonCode != model.ReasonCounterexampleFound ||
			failRes.Counterexample == nil || !failRes.Counterexample.ReproducibleInEvaluator {
			t.Fatalf("expected disproven console fallback for TLC violation without ITF, got %+v", failRes)
		}
	})

	t.Run("RenderText sanitizes untrusted ANSI in ITF trace field", func(t *testing.T) {
		t.Parallel()
		out := quintgate.RenderText(quintgate.Result{
			Schema:              quintgate.SchemaVersion,
			Outcome:             model.OutcomeDisproven,
			ReasonCode:          model.ReasonCounterexampleFound,
			Summary:             "invariant violated",
			FilesChecked:        1,
			DeclarationsChecked: 1,
			Counterexample: &model.Counterexample{
				ObligationID: quintgate.DefaultObligationID,
				Summary:      "violated",
				BaseResult:   "property holds",
				HeadResult:   "invariant violated",
				Input: map[string]any{
					"trace_format": "itf",
					"trace":        "State 0:\n  x = \"bad\x1b[31m\"",
				},
				ReproducibleInEvaluator: true,
			},
		})
		if strings.Contains(out, "\x1b") {
			t.Fatalf("RenderText leaked ANSI escape from ITF trace:\n%q", out)
		}
		if !strings.Contains(out, "  trace (ITF delta):\n    State 0:\n      x = \"bad\\x1b[31m\"") {
			t.Fatalf("unexpected RenderText sanitized ITF output:\n%s", out)
		}
	})

	t.Run("identical traces differing only in #meta.description produce identical trace_sha256 and CounterexampleDigest", func(t *testing.T) {
		t.Parallel()
		itfA := []byte(`{
  "#meta": {"format": "ITF", "description": "Created by Apalache on Thu Dec 31 05:28:09 GMT 2026"},
  "vars": ["count", "s"],
  "states": [
    {"#meta": {"index": 0}, "count": {"#bigint": "0"}, "s": {"#set": [{"#bigint": "2"}, {"#bigint": "1"}]}},
    {"#meta": {"index": 1}, "count": {"#bigint": "-1"}, "s": {"#set": [{"#bigint": "1"}, {"#bigint": "2"}]}}
  ]
}`)
		itfB := []byte(`{
  "#meta": {"format": "ITF", "description": "Created by Apalache on Thu Dec 31 09:45:12 GMT 2026"},
  "vars": ["s", "count"],
  "states": [
    {"#meta": {"index": 0}, "count": {"#bigint": "0"}, "s": {"#set": [{"#bigint": "1"}, {"#bigint": "2"}]}},
    {"#meta": {"index": 1}, "count": {"#bigint": "-1"}, "s": {"#set": [{"#bigint": "2"}, {"#bigint": "1"}]}}
  ]
}`)
		runWith := func(payload []byte) quintgate.Result {
			return quintgate.VerifyProject(t.Context(), quintgate.Options{
				ProjectDir: dir,
				Invariants: []string{"safetyInv"},
				LookPath:   func(string) (string, error) { return "/fake/quint", nil },
				ExecCmd: func(_ context.Context, _, _ string, args ...string) (string, error) {
					if args[0] == "verify" {
						if err := os.WriteFile(extractOutITFPath(args), payload, 0o600); err != nil {
							t.Fatalf("write ITF: %v", err)
						}
						return "[violation] Found an issue", errors.New("exit status 1")
					}
					return "ok", nil
				},
			})
		}
		resA := runWith(itfA)
		resB := runWith(itfB)
		if resA.Outcome != model.OutcomeDisproven || resB.Outcome != model.OutcomeDisproven {
			t.Fatalf("expected both runs disproven, got %s and %s", resA.Outcome, resB.Outcome)
		}
		if resA.Counterexample.Input["trace_sha256"] != resB.Counterexample.Input["trace_sha256"] {
			t.Fatalf("trace_sha256 drifted across #meta.description timestamps: %v vs %v",
				resA.Counterexample.Input["trace_sha256"], resB.Counterexample.Input["trace_sha256"])
		}
		if resA.Obligation.CounterexampleDigest == "" || resA.Obligation.CounterexampleDigest != resB.Obligation.CounterexampleDigest {
			t.Fatalf("CounterexampleDigest drifted across #meta.description timestamps: %q vs %q",
				resA.Obligation.CounterexampleDigest, resB.Obligation.CounterexampleDigest)
		}
	})

	t.Run("directory at ITF output path fails closed as failed/certificate_invalid", func(t *testing.T) {
		t.Parallel()
		res := quintgate.VerifyProject(t.Context(), quintgate.Options{
			ProjectDir: dir,
			Invariants: []string{"safetyInv"},
			LookPath:   func(string) (string, error) { return "/fake/quint", nil },
			ExecCmd: func(_ context.Context, _, _ string, args ...string) (string, error) {
				if args[0] == "verify" {
					if err := os.Mkdir(extractOutITFPath(args), 0o700); err != nil {
						t.Fatalf("mkdir ITF dir: %v", err)
					}
					return "", nil
				}
				return "ok", nil
			},
		})
		if res.Outcome != model.OutcomeFailed || res.ReasonCode != model.ReasonCertificateInvalid {
			t.Fatalf("expected failed/certificate_invalid for directory at ITF path, got %+v", res)
		}
	})

	t.Run("FIFO at ITF output path fails closed as failed/certificate_invalid", func(t *testing.T) {
		t.Parallel()
		if runtime.GOOS == "windows" {
			t.Skip("mkfifo requires POSIX")
		}
		if _, err := exec.LookPath("mkfifo"); err != nil {
			t.Skip("mkfifo not available")
		}
		res := quintgate.VerifyProject(t.Context(), quintgate.Options{
			ProjectDir: dir,
			Invariants: []string{"safetyInv"},
			LookPath:   func(string) (string, error) { return "/fake/quint", nil },
			ExecCmd: func(ctx context.Context, _, _ string, args ...string) (string, error) {
				if args[0] == "verify" {
					if out, err := exec.CommandContext(ctx, "mkfifo", extractOutITFPath(args)).CombinedOutput(); err != nil {
						t.Fatalf("mkfifo ITF: %v (%s)", err, string(out))
					}
					return "", nil
				}
				return "ok", nil
			},
		})
		if res.Outcome != model.OutcomeFailed || res.ReasonCode != model.ReasonCertificateInvalid {
			t.Fatalf("expected failed/certificate_invalid for FIFO at ITF path, got %+v", res)
		}
	})

	t.Run("large ITF trace caps delta_trace JSON at MaxBuildOutputBytes and sets trace_truncated", func(t *testing.T) {
		t.Parallel()
		var sb strings.Builder
		sb.WriteString(`{"#meta":{"format":"ITF"},"states":[`)
		chunk := strings.Repeat("a", 4000)
		for i := range 30 {
			if i > 0 {
				sb.WriteByte(',')
			}
			fmt.Fprintf(&sb, `{"#meta":{"index":%d},"payload":"%s-%02d"}`, i, chunk, i)
		}
		sb.WriteString(`]}`)
		largeITF := []byte(sb.String())

		res := quintgate.VerifyProject(t.Context(), quintgate.Options{
			ProjectDir: dir,
			Invariants: []string{"safetyInv"},
			LookPath:   func(string) (string, error) { return "/fake/quint", nil },
			ExecCmd: func(_ context.Context, _, _ string, args ...string) (string, error) {
				if args[0] == "verify" {
					if err := os.WriteFile(extractOutITFPath(args), largeITF, 0o600); err != nil {
						t.Fatalf("write large ITF: %v", err)
					}
					return "[violation] Found an issue", errors.New("exit status 1")
				}
				return "ok", nil
			},
		})
		if res.Outcome != model.OutcomeDisproven || res.Counterexample == nil {
			t.Fatalf("expected disproven with counterexample, got %+v", res)
		}
		if truncated, _ := res.Counterexample.Input["trace_truncated"].(bool); !truncated {
			t.Fatalf("expected trace_truncated=true in counterexample.input, got %#v", res.Counterexample.Input["trace_truncated"])
		}
		if res.Counterexample.Input["step_count"] != 30 {
			t.Fatalf("expected step_count=30, got %v", res.Counterexample.Input["step_count"])
		}
		dtBytes, err := json.Marshal(res.Counterexample.Input["delta_trace"])
		if err != nil {
			t.Fatalf("marshal delta_trace: %v", err)
		}
		if len(dtBytes) > quintgate.MaxBuildOutputBytes {
			t.Fatalf("delta_trace JSON exceeded MaxBuildOutputBytes: %d > %d", len(dtBytes), quintgate.MaxBuildOutputBytes)
		}
		traceText, _ := res.Counterexample.Input["trace"].(string)
		if !strings.HasSuffix(traceText, "\n... (trace truncated)") {
			t.Fatalf("expected truncation notice in formatted text, tail=%q", traceText[max(0, len(traceText)-40):])
		}
	})
}

func TestParseITFTraceOutOfRangeBigIntNoStringCollisionAndUnquotedFormat(t *testing.T) {
	t.Parallel()

	raw := []byte(`{
  "#meta": {"format": "ITF"},
  "states": [
    {"#meta": {"index": 0}, "v": {"#bigint": "999999999999999999999999999999"}},
    {"#meta": {"index": 1}, "v": "999999999999999999999999999999"}
  ]
}`)
	trace, err := quintgate.ParseITFTrace(raw)
	if err != nil {
		t.Fatalf("ParseITFTrace: %v", err)
	}
	if !reflect.DeepEqual(trace.Steps[0].State["v"], map[string]any{"#bigint": "999999999999999999999999999999"}) {
		t.Fatalf("step 0 should preserve #bigint wrapper, got %#v", trace.Steps[0].State["v"])
	}
	if trace.Steps[1].Changes == nil || trace.Steps[1].Changes["v"] != "999999999999999999999999999999" {
		t.Fatalf("transition from out-of-range #bigint to identical-digits string must emit a delta, got %+v", trace.Steps[1])
	}
	text := quintgate.FormatDeltaTraceText(trace)
	want := "State 0:\n  v = 999999999999999999999999999999\nState 1 (changed):\n  v = \"999999999999999999999999999999\""
	if text != want {
		t.Fatalf("FormatDeltaTraceText mismatch:\n got:\n%s\nwant:\n%s", text, want)
	}
}

func TestParseITFTraceDeepNestedSetLinearPerformanceAndStep0Truncation(t *testing.T) {
	t.Parallel()

	// Build a ~1.8 MB payload containing a 28-deep nested #set to verify bottom-up
	// canonicalization avoids repeated subtree re-serialization blowup.
	const depth = 28
	leaf := strings.Repeat("x", 1800000)
	var nested strings.Builder
	nested.Grow(len(leaf) + 1024)
	nested.WriteString(`{"#meta":{"format":"ITF"},"states":[{"#meta":{"index":0},"small":{"#bigint":"7"},"deep":`)
	for range depth {
		nested.WriteString(`{"#set":[`)
	}
	nested.WriteByte('"')
	nested.WriteString(leaf)
	nested.WriteByte('"')
	for range depth {
		nested.WriteString(`]}`)
	}
	nested.WriteString(`}]}`)

	start := time.Now()
	trace, err := quintgate.ParseITFTrace([]byte(nested.String()))
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("ParseITFTrace on 1.8 MB 28-deep nested set failed: %v", err)
	}
	if elapsed >= time.Second {
		t.Fatalf("ParseITFTrace on 1.8 MB 28-deep nested set took %s (expected < 1s)", elapsed)
	}
	if !trace.Truncated || trace.StepCount != 1 || len(trace.Steps) != 1 {
		t.Fatalf("expected Step 0 truncation on 1.8 MB nested set, got truncated=%v stepCount=%d len=%d",
			trace.Truncated, trace.StepCount, len(trace.Steps))
	}
	// The small field should still survive Step 0 field truncation while the 1.8 MB field is dropped.
	if trace.Steps[0].State["small"] != int64(7) {
		t.Fatalf("expected small field preserved in Step 0, got %#v", trace.Steps[0].State)
	}
	if _, hasDeep := trace.Steps[0].State["deep"]; hasDeep {
		t.Fatal("oversized deep field should have been omitted from truncated Step 0")
	}
	dtBytes, err := json.Marshal(trace.Steps)
	if err != nil {
		t.Fatalf("json.Marshal(trace.Steps): %v", err)
	}
	if len(dtBytes) > quintgate.MaxBuildOutputBytes {
		t.Fatalf("truncated Step 0 exceeded MaxBuildOutputBytes: %d > %d", len(dtBytes), quintgate.MaxBuildOutputBytes)
	}
	if text := quintgate.FormatDeltaTraceText(trace); !strings.HasSuffix(text, "\n... (trace truncated)") {
		t.Fatalf("expected truncation notice in FormatDeltaTraceText:\n%s", text)
	}
}

func TestVerifyProjectITFDigestCoversFullUntruncatedTrace(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	writeFile(t, dir, "Spec.qnt", "module Spec {\n  var clock: int\n  val safetyInv = clock >= 0\n  action init = clock' = 0\n  action step = clock' = clock + 1\n}\n")

	runWithITF := func(t *testing.T, payload []byte) quintgate.Result {
		t.Helper()
		return quintgate.VerifyProject(t.Context(), quintgate.Options{
			ProjectDir: dir,
			Invariants: []string{"safetyInv"},
			LookPath:   func(string) (string, error) { return "/fake/quint", nil },
			ExecCmd: func(_ context.Context, _, _ string, args ...string) (string, error) {
				if args[0] == "verify" {
					if err := os.WriteFile(extractOutITFPath(args), payload, 0o600); err != nil {
						t.Fatalf("write ITF: %v", err)
					}
					return "[violation] Found an issue", errors.New("exit status 1")
				}
				return "ok", nil
			},
		})
	}

	t.Run("330-step truncated lease-map traces differing only at step 329 clock have distinct digests", func(t *testing.T) {
		t.Parallel()
		buildLeaseTrace := func(finalClock int) []byte {
			var sb strings.Builder
			sb.WriteString(`{"#meta":{"format":"ITF","description":"ts"},"vars":["clock","leases"],"states":[`)
			for i := range 330 {
				if i > 0 {
					sb.WriteByte(',')
				}
				clk := i
				if i == 329 {
					clk = finalClock
				}
				fmt.Fprintf(&sb,
					`{"#meta":{"index":%d},"clock":{"#bigint":"%d"},"leases":{"#map":[["repo-a/w%d",{"expiresAt":{"#bigint":"%d"},"owner":"worker-%d","resPRs":{"#bigint":"1"},"resRepos":{"#bigint":"1"},"resSteps":{"#bigint":"2"},"token":{"#bigint":"%d"}}],["repo-b/w%d",{"expiresAt":{"#bigint":"%d"},"owner":"worker-2","resPRs":{"#bigint":"0"},"resRepos":{"#bigint":"1"},"resSteps":{"#bigint":"1"},"token":{"#bigint":"%d"}}]]}}`,
					i, clk, i, i+10, i%2, i+1, i, i+20, i+2,
				)
			}
			sb.WriteString(`]}`)
			return []byte(sb.String())
		}

		resA := runWithITF(t, buildLeaseTrace(329))
		resB := runWithITF(t, buildLeaseTrace(9999))
		if resA.Outcome != model.OutcomeDisproven || resB.Outcome != model.OutcomeDisproven {
			t.Fatalf("expected disproven for both runs, got %s and %s", resA.Outcome, resB.Outcome)
		}
		if truncated, _ := resA.Counterexample.Input["trace_truncated"].(bool); !truncated {
			t.Fatal("expected 330-step lease-map trace to be truncated at 64 KiB")
		}
		if resA.Counterexample.Input["step_count"] != 330 || resB.Counterexample.Input["step_count"] != 330 {
			t.Fatalf("expected step_count=330, got %v and %v", resA.Counterexample.Input["step_count"], resB.Counterexample.Input["step_count"])
		}
		if resA.Counterexample.Input["trace_sha256"] == resB.Counterexample.Input["trace_sha256"] {
			t.Fatalf("truncated tail change at step 329 produced identical trace_sha256: %v", resA.Counterexample.Input["trace_sha256"])
		}
		if resA.Obligation.CounterexampleDigest == resB.Obligation.CounterexampleDigest {
			t.Fatalf("truncated tail change at step 329 produced identical CounterexampleDigest: %q", resA.Obligation.CounterexampleDigest)
		}
	})

	t.Run("oversized Step 0 traces (70000 a vs 70000 b) have distinct digests", func(t *testing.T) {
		t.Parallel()
		makeStep0 := func(ch string) []byte {
			return []byte(`{"#meta":{"format":"ITF"},"states":[{"#meta":{"index":0},"blob":"` + strings.Repeat(ch, 70000) + `","clock":{"#bigint":"1"}}]}`)
		}
		resA := runWithITF(t, makeStep0("a"))
		resB := runWithITF(t, makeStep0("b"))
		if resA.Outcome != model.OutcomeDisproven || resB.Outcome != model.OutcomeDisproven {
			t.Fatalf("expected disproven for both oversized Step 0 runs, got %s and %s", resA.Outcome, resB.Outcome)
		}
		if truncated, _ := resA.Counterexample.Input["trace_truncated"].(bool); !truncated {
			t.Fatal("expected oversized Step 0 trace to set trace_truncated=true")
		}
		if resA.Counterexample.Input["trace_sha256"] == resB.Counterexample.Input["trace_sha256"] {
			t.Fatalf("oversized Step 0 payloads produced identical trace_sha256: %v", resA.Counterexample.Input["trace_sha256"])
		}
		if resA.Obligation.CounterexampleDigest == resB.Obligation.CounterexampleDigest {
			t.Fatalf("oversized Step 0 payloads produced identical CounterexampleDigest: %q", resA.Obligation.CounterexampleDigest)
		}
	})

	t.Run("traces differing only in #meta.description produce identical trace_sha256 and CounterexampleDigest", func(t *testing.T) {
		t.Parallel()
		makeDesc := func(desc string) []byte {
			return []byte(`{"#meta":{"format":"ITF","description":"` + desc + `"},"states":[{"#meta":{"index":0},"clock":{"#bigint":"0"}},{"#meta":{"index":1},"clock":{"#bigint":"-1"}}]}`)
		}
		resA := runWithITF(t, makeDesc("Created by Apalache on Thu Dec 31 06:00:00 GMT 2026"))
		resB := runWithITF(t, makeDesc("Created by Apalache on Thu Dec 31 06:05:00 GMT 2026"))
		if resA.Counterexample.Input["trace_sha256"] != resB.Counterexample.Input["trace_sha256"] {
			t.Fatalf("trace_sha256 drifted across #meta.description: %v vs %v",
				resA.Counterexample.Input["trace_sha256"], resB.Counterexample.Input["trace_sha256"])
		}
		if resA.Obligation.CounterexampleDigest != resB.Obligation.CounterexampleDigest {
			t.Fatalf("CounterexampleDigest drifted across #meta.description: %q vs %q",
				resA.Obligation.CounterexampleDigest, resB.Obligation.CounterexampleDigest)
		}
	})
}
