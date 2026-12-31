package quintgate_test

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/mattpjohnston/latis/internal/quintgate"
	"github.com/mattpjohnston/latis/internal/receipt"
)

func FuzzParseQuintSpec(f *testing.F) {
	f.Add([]byte("module M { var x: int val safetyInv = x >= 0 action step = x' = x + 1 }\n"))
	f.Add([]byte("// comment\n/* block { */\nmodule A { pure def f(a: int): bool = a > 0 temporal t = always(f(1)) assume _ = true }\n"))
	f.Add([]byte("module Outer { module Inner = Base(N = 3) val s = \"escaped \\\" quote \\\\\" }\n"))
	f.Add([]byte("module M { val safetyInv = ((true)) }\n"))
	f.Add([]byte("module M { val bad = (1 + 2] }\n"))
	f.Add([]byte("module M { val bad = 1\x00 }\n"))
	f.Add([]byte("/* unclosed comment"))

	f.Fuzz(func(t *testing.T, src []byte) {
		parsed, err := quintgate.ParseSpec("Fuzz.qnt", src)
		if err != nil {
			return
		}
		if bytes.IndexByte(src, 0) >= 0 {
			t.Fatalf("ParseSpec accepted NUL byte")
		}
		if !utf8.Valid(src) {
			t.Fatalf("ParseSpec accepted invalid UTF-8")
		}
		for _, d := range parsed.Declarations {
			if strings.TrimSpace(d.FullName) == "" {
				t.Fatalf("empty FullName in parsed declaration: %+v", d)
			}
			if strings.TrimSpace(d.BodyNormalized) == "" {
				t.Fatalf("empty BodyNormalized in parsed declaration: %+v", d)
			}
		}
		// Identical base and head declarations must produce zero drift violations.
		if drift := quintgate.CompareSpecDeclarations(parsed.Declarations, parsed.Declarations, nil); len(drift) != 0 {
			t.Fatalf("self-comparison produced drift violations: %+v", drift)
		}
		// CompareSpecDeclarations and CheckVacuity must be deterministic.
		d1 := quintgate.CompareSpecDeclarations(parsed.Declarations, nil, nil)
		d2 := quintgate.CompareSpecDeclarations(parsed.Declarations, nil, nil)
		if len(d1) != len(d2) {
			t.Fatalf("non-deterministic CompareSpecDeclarations lengths: %d vs %d", len(d1), len(d2))
		}
		v1 := quintgate.CheckVacuity(parsed.Declarations, nil)
		v2 := quintgate.CheckVacuity(parsed.Declarations, nil)
		if len(v1) != len(v2) {
			t.Fatalf("non-deterministic CheckVacuity lengths: %d vs %d", len(v1), len(v2))
		}
	})
}

func FuzzParseITFTrace(f *testing.F) {
	f.Add([]byte(`{"#meta":{"format":"ITF"},"vars":["x","s","m","t"],"states":[{"#meta":{"index":0,"action":"init"},"x":{"#bigint":"0"},"s":{"#set":[{"#bigint":"2"},{"#bigint":"1"}]},"m":{"#map":[["b",{"#bigint":"2"}],["a",{"#bigint":"1"}]]},"t":{"#tup":[{"#bigint":"1"},"ok"]}},{"#meta":{"index":1},"mbt::actionTaken":"step","x":{"#bigint":"1"},"s":{"#set":[{"#bigint":"1"},{"#bigint":"2"}]},"m":{"#map":[["a",{"#bigint":"1"}],["b",{"#bigint":"2"}]]},"t":{"#tup":[{"#bigint":"2"},"ok"]}}]}`))
	f.Add([]byte(`{"states":[{"#meta":{"index":0},"big":{"#bigint":"999999999999999999999999999"},"u":{"#unserializable":"fn"},"a":1},{"a":2}]}`))
	f.Add([]byte(`{"states":[{"x":1,"x":2}]}`))
	f.Add([]byte(`{"#meta":{"format":"OTHER"},"states":[{"x":1}]}`))
	f.Add([]byte(`{"states":[]}`))
	f.Add([]byte(`{"states":[{"x":1}]} {}`))
	f.Add([]byte("{\"states\":[{\"x\":1}]}\x00"))
	f.Add([]byte(`{"states":[{"x":` + strings.Repeat(`[`, 70) + `1` + strings.Repeat(`]`, 70) + `}]}`))

	f.Fuzz(func(t *testing.T, raw []byte) {
		trace, err := quintgate.ParseITFTrace(raw)
		if err != nil {
			return
		}
		if int64(len(raw)) > quintgate.MaxITFBytes {
			t.Fatalf("ParseITFTrace accepted oversized input (%d > %d)", len(raw), quintgate.MaxITFBytes)
		}
		if bytes.IndexByte(raw, 0) >= 0 {
			t.Fatalf("ParseITFTrace accepted NUL byte")
		}
		if !utf8.Valid(raw) {
			t.Fatalf("ParseITFTrace accepted invalid UTF-8")
		}
		if trace.Format != "ITF" || len(trace.Steps) == 0 || trace.StepCount < len(trace.Steps) {
			t.Fatalf("invalid DeltaTrace invariants: %+v", trace)
		}
		if !trace.Truncated && trace.StepCount != len(trace.Steps) {
			t.Fatalf("non-truncated DeltaTrace step_count mismatch: %d vs %d", trace.StepCount, len(trace.Steps))
		}
		stepsJSON, err := json.Marshal(trace.Steps)
		if err != nil {
			t.Fatalf("json.Marshal(trace.Steps) failed: %v", err)
		}
		if len(stepsJSON) > quintgate.MaxBuildOutputBytes {
			t.Fatalf("serialized delta_trace exceeded MaxBuildOutputBytes: %d > %d", len(stepsJSON), quintgate.MaxBuildOutputBytes)
		}
		canon1, err := receipt.CanonicalJSON(trace)
		if err != nil {
			t.Fatalf("CanonicalJSON(DeltaTrace) failed: %v", err)
		}
		trace2, err := quintgate.ParseITFTrace(raw)
		if err != nil {
			t.Fatalf("ParseITFTrace non-deterministic error on second call: %v", err)
		}
		canon2, err := receipt.CanonicalJSON(trace2)
		if err != nil {
			t.Fatalf("CanonicalJSON(DeltaTrace second) failed: %v", err)
		}
		if !bytes.Equal(canon1, canon2) {
			t.Fatalf("ParseITFTrace is non-deterministic:\n%s\nvs\n%s", canon1, canon2)
		}
		rendered := quintgate.FormatDeltaTraceText(trace)
		if len(rendered) > quintgate.MaxBuildOutputBytes {
			t.Fatalf("FormatDeltaTraceText exceeded MaxBuildOutputBytes: %d", len(rendered))
		}
		if trace.Truncated && !strings.HasSuffix(rendered, "\n... (trace truncated)") {
			t.Fatalf("truncated DeltaTrace missing truncation notice in formatted text")
		}
		if !utf8.ValidString(rendered) {
			t.Fatalf("FormatDeltaTraceText produced invalid UTF-8")
		}
	})
}
