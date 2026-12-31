package agentpolicy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/testutil"
)

func TestEnforcementLevelAndToolPredicates(t *testing.T) {
	t.Parallel()

	validLevels := []EnforcementLevel{
		EnforcementDeclared,
		EnforcementEvaluated,
		EnforcementActivelyEnforced,
		EnforcementExternallyVerified,
	}
	for _, lvl := range validLevels {
		if !lvl.IsValid() {
			t.Errorf("EnforcementLevel(%q).IsValid() = false, want true", lvl)
		}
	}
	for _, bad := range []EnforcementLevel{"", "enforced", "DECLARED"} {
		if bad.IsValid() {
			t.Errorf("EnforcementLevel(%q).IsValid() = true, want false", bad)
		}
	}

	if len(KnownTools) != 6 {
		t.Fatalf("len(KnownTools) = %d, want 6", len(KnownTools))
	}
	for _, tool := range KnownTools {
		if !IsKnownTool(tool) {
			t.Errorf("IsKnownTool(%q) = false, want true", tool)
		}
	}
	for _, unknown := range []string{"", "*", "Bash(*)", "rm", "READ_FILE"} {
		if IsKnownTool(unknown) {
			t.Errorf("IsKnownTool(%q) = true, want false", unknown)
		}
		if IsMutatingTool(unknown) {
			t.Errorf("IsMutatingTool(%q) = true, want false", unknown)
		}
		if IsFileMutatingTool(unknown) {
			t.Errorf("IsFileMutatingTool(%q) = true, want false", unknown)
		}
	}

	if IsMutatingTool("read_file") || IsMutatingTool("list_files") {
		t.Error("read_file and list_files must not be mutating")
	}
	for _, mut := range []string{"edit_file", "write_file", "delete_file", "shell_exec"} {
		if !IsMutatingTool(mut) {
			t.Errorf("IsMutatingTool(%q) = false, want true", mut)
		}
	}
	if IsFileMutatingTool("shell_exec") || IsFileMutatingTool("read_file") || IsFileMutatingTool("list_files") {
		t.Error("only edit_file, write_file, delete_file should be file-mutating")
	}
	for _, fm := range []string{"edit_file", "write_file", "delete_file"} {
		if !IsFileMutatingTool(fm) {
			t.Errorf("IsFileMutatingTool(%q) = false, want true", fm)
		}
	}
}

func TestParseStrictValidAndDefaults(t *testing.T) {
	t.Parallel()

	raw := []byte(`{
		"schema": "latis-agent-policy/v1",
		"read_only": false,
		"allowed_tools": ["read_file", "edit_file", "write_file"],
		"denied_tools": ["shell_exec"],
		"write_globs": ["internal/**", "cmd/**/*.go"],
		"require_approval_for": ["write_file"],
		"max_file_bytes": 4096,
		"max_tool_calls": 16
	}`)
	p, err := ParseStrict(raw)
	if err != nil {
		t.Fatalf("ParseStrict valid failed: %v", err)
	}
	if p.Schema != SchemaVersion || p.ReadOnly || p.MaxFileBytes != 4096 || p.MaxToolCalls != 16 {
		t.Fatalf("unexpected parsed policy: %+v", p)
	}

	// Minimal policy with default caps and omitted lists.
	minimal, err := ParseStrict([]byte(`{"schema": "latis-agent-policy/v1"}`))
	if err != nil {
		t.Fatalf("ParseStrict minimal failed: %v", err)
	}
	cp, err := Compile(minimal)
	if err != nil {
		t.Fatalf("Compile minimal failed: %v", err)
	}
	if cp.EffectiveMaxFileBytes() != DefaultMaxFileBytes {
		t.Errorf("EffectiveMaxFileBytes() = %d, want %d", cp.EffectiveMaxFileBytes(), DefaultMaxFileBytes)
	}
	if cp.EffectiveMaxToolCalls() != DefaultMaxToolCalls {
		t.Errorf("EffectiveMaxToolCalls() = %d, want %d", cp.EffectiveMaxToolCalls(), DefaultMaxToolCalls)
	}

	// Go json.Marshal round-trip with nil slices ("null") must parse strictly.
	marshaled, err := json.Marshal(Policy{Schema: SchemaVersion, ReadOnly: true})
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	rt, err := ParseStrict(marshaled)
	if err != nil {
		t.Fatalf("ParseStrict round-trip failed: %v", err)
	}
	if !rt.ReadOnly || rt.CanonicalDigest() != (Policy{Schema: SchemaVersion, ReadOnly: true}).CanonicalDigest() {
		t.Fatalf("round-trip mismatch: %+v", rt)
	}
}

func TestParseStrictRejectsMalformedAndInvalid(t *testing.T) {
	t.Parallel()

	oversized := append([]byte(`{"schema":"latis-agent-policy/v1"}`), bytes.Repeat([]byte(" "), MaxPolicyBytes)...)

	cases := []struct {
		name    string
		input   []byte
		wantErr error
	}{
		{name: "empty", input: []byte("")},
		{name: "whitespace_only", input: []byte("   \n\t ")},
		{name: "oversized", input: oversized},
		{name: "nul_byte", input: []byte("{\"schema\":\"latis-agent-policy/v1\"\x00}")},
		{name: "invalid_utf8", input: []byte("{\"schema\":\"latis-agent-policy/v1\",\xff}")},
		{name: "array_root", input: []byte(`[]`)},
		{name: "null_root", input: []byte(`null`)},
		{name: "string_root", input: []byte(`"latis-agent-policy/v1"`)},
		{name: "number_root", input: []byte(`42`)},
		{name: "trailing_object", input: []byte(`{"schema":"latis-agent-policy/v1"} {}`)},
		{name: "trailing_token", input: []byte(`{"schema":"latis-agent-policy/v1"} 123`)},
		{name: "unknown_field", input: []byte(`{"schema":"latis-agent-policy/v1","extra":true}`)},
		{name: "miscased_schema", input: []byte(`{"Schema":"latis-agent-policy/v1"}`)},
		{name: "miscased_read_only", input: []byte(`{"schema":"latis-agent-policy/v1","Read_Only":true}`)},
		{name: "duplicate_key", input: []byte(`{"schema":"latis-agent-policy/v1","read_only":true,"read_only":false}`)},
		{name: "case_folded_duplicate", input: []byte(`{"schema":"latis-agent-policy/v1","read_only":true,"READ_ONLY":false}`)},
		{name: "unicode_folded_duplicate", input: []byte("{\"schema\":\"latis-agent-policy/v1\",\"\u017fchema\":\"latis-agent-policy/v1\"}")},
		{name: "wrong_type_read_only", input: []byte(`{"schema":"latis-agent-policy/v1","read_only":"true"}`)},
		{name: "null_read_only", input: []byte(`{"schema":"latis-agent-policy/v1","read_only":null}`)},
		{name: "float_max_file_bytes", input: []byte(`{"schema":"latis-agent-policy/v1","max_file_bytes":10.5}`)},
		{name: "exponent_max_tool_calls", input: []byte(`{"schema":"latis-agent-policy/v1","max_tool_calls":1e2}`)},
		{name: "negative_max_file_bytes", input: []byte(`{"schema":"latis-agent-policy/v1","max_file_bytes":-1}`)},
		{name: "negative_zero_max_tool_calls", input: []byte(`{"schema":"latis-agent-policy/v1","max_tool_calls":-0}`)},
		{name: "negative_max_tool_calls", input: []byte(`{"schema":"latis-agent-policy/v1","max_tool_calls":-5}`)},
		{name: "null_max_file_bytes", input: []byte(`{"schema":"latis-agent-policy/v1","max_file_bytes":null}`)},
		{name: "null_tool_element", input: []byte(`{"schema":"latis-agent-policy/v1","allowed_tools":["read_file",null]}`)},
		{name: "non_string_tool_element", input: []byte(`{"schema":"latis-agent-policy/v1","allowed_tools":[123]}`)},
		{name: "missing_schema", input: []byte(`{"read_only":true}`)},
		{name: "wrong_schema", input: []byte(`{"schema":"latis-agent-policy/v2"}`)},
		{name: "wildcard_allowed_tool", input: []byte(`{"schema":"latis-agent-policy/v1","allowed_tools":["*"]}`)},
		{name: "bash_wildcard_tool", input: []byte(`{"schema":"latis-agent-policy/v1","allowed_tools":["Bash(*)"]}`)},
		{name: "unknown_denied_tool", input: []byte(`{"schema":"latis-agent-policy/v1","denied_tools":["exec"]}`)},
		{name: "unknown_approval_tool", input: []byte(`{"schema":"latis-agent-policy/v1","require_approval_for":["git_push"]}`)},
		{name: "unsafe_glob_dotgit", input: []byte(`{"schema":"latis-agent-policy/v1","write_globs":[".git/**"]}`), wantErr: ErrUnsafePath},
		{name: "unsafe_glob_traversal", input: []byte(`{"schema":"latis-agent-policy/v1","write_globs":["../secret"]}`), wantErr: ErrUnsafePath},
		{name: "unsafe_glob_backslash", input: []byte(`{"schema":"latis-agent-policy/v1","write_globs":["internal\\a.go"]}`), wantErr: ErrUnsafePath},
		{name: "unsafe_glob_drive", input: []byte(`{"schema":"latis-agent-policy/v1","write_globs":["C:foo.go"]}`), wantErr: ErrUnsafePath},
		{name: "unsupported_glob_question", input: []byte(`{"schema":"latis-agent-policy/v1","write_globs":["a?.go"]}`), wantErr: ErrUnsupportedGlob},
		{name: "unsupported_glob_brackets", input: []byte(`{"schema":"latis-agent-policy/v1","write_globs":["[a-z].go"]}`), wantErr: ErrUnsupportedGlob},
		{name: "unsupported_glob_braces", input: []byte(`{"schema":"latis-agent-policy/v1","write_globs":["{a,b}.go"]}`), wantErr: ErrUnsupportedGlob},
		{name: "unsupported_glob_partial_doublestar", input: []byte(`{"schema":"latis-agent-policy/v1","write_globs":["foo**bar"]}`), wantErr: ErrUnsupportedGlob},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := ParseStrict(tc.input)
			if err == nil {
				t.Fatalf("ParseStrict(%s) succeeded, want error", tc.name)
			}
			if tc.wantErr != nil && !errors.Is(err, tc.wantErr) {
				t.Fatalf("ParseStrict(%s) error = %v, want errors.Is(..., %v)", tc.name, err, tc.wantErr)
			}
		})
	}
}

func TestCanonicalDigestDeterministic(t *testing.T) {
	t.Parallel()

	p1 := Policy{
		Schema:             SchemaVersion,
		ReadOnly:           false,
		AllowedTools:       []string{"write_file", "read_file", "write_file"},
		DeniedTools:        []string{"shell_exec", "delete_file", "shell_exec"},
		WriteGlobs:         []string{"cmd/**/*.go", "internal/**", "internal/**"},
		RequireApprovalFor: []string{"write_file", "edit_file", "edit_file"},
		MaxFileBytes:       8192,
		MaxToolCalls:       32,
	}
	p2 := Policy{
		Schema:             SchemaVersion,
		ReadOnly:           false,
		AllowedTools:       []string{"read_file", "write_file"},
		DeniedTools:        []string{"delete_file", "shell_exec"},
		WriteGlobs:         []string{"internal/**", "cmd/**/*.go"},
		RequireApprovalFor: []string{"edit_file", "write_file"},
		MaxFileBytes:       8192,
		MaxToolCalls:       32,
	}

	d1 := p1.CanonicalDigest()
	d2 := p2.CanonicalDigest()
	if !strings.HasPrefix(d1, "sha256:") || len(d1) != len("sha256:")+64 {
		t.Fatalf("unexpected digest format: %q", d1)
	}
	if d1 != d2 {
		t.Fatalf("digests differ for equivalent sets: %s != %s", d1, d2)
	}

	nilSlices := Policy{Schema: SchemaVersion}
	emptySlices := Policy{
		Schema:             SchemaVersion,
		AllowedTools:       []string{},
		DeniedTools:        []string{},
		WriteGlobs:         []string{},
		RequireApprovalFor: []string{},
	}
	if nilSlices.CanonicalDigest() != emptySlices.CanonicalDigest() {
		t.Fatalf("nil vs empty slices produced different digests: %s vs %s",
			nilSlices.CanonicalDigest(), emptySlices.CanonicalDigest())
	}

	modified := p2
	modified.MaxFileBytes = 8193
	if modified.CanonicalDigest() == d2 {
		t.Fatal("digest did not change after modifying MaxFileBytes")
	}
}

func TestNormalizeRelPathAndValidateGlobSyntax(t *testing.T) {
	t.Parallel()

	validPaths := []string{
		"a",
		"README.md",
		"internal/agentpolicy/types.go",
		".github/workflows/ci.yml",
		".gitignore",
		".latis/agent-policy.json",
		"a b/c.txt",
		"foo:bar",
		"1:bar",
		"a/.../b",
	}
	for _, p := range validPaths {
		got, err := NormalizeRelPath(p)
		if err != nil {
			t.Errorf("NormalizeRelPath(%q) unexpected error: %v", p, err)
		}
		if got != p {
			t.Errorf("NormalizeRelPath(%q) = %q, want %q", p, got, p)
		}
	}

	unsafePaths := []string{
		"",
		"   ",
		" a",
		"a ",
		"a\x00b",
		"a\nb",
		"a\tb",
		"a\u0085b",
		"a\u0090b",
		"a\xffb",
		"\xc3\x28",
		"\u00a0a",
		"a\u00a0",
		"a\u2000",
		"\u3000a",
		"/etc/passwd",
		"a/",
		"a//b",
		`a\b`,
		"C:foo",
		"c:/foo",
		".",
		"..",
		"./a",
		"../a",
		"a/./b",
		"a/../b",
		"a/.",
		"a/..",
		".git",
		".git/config",
		".git/hooks/pre-commit",
	}
	for _, p := range unsafePaths {
		if _, err := NormalizeRelPath(p); !errors.Is(err, ErrUnsafePath) {
			t.Errorf("NormalizeRelPath(%q) err = %v, want ErrUnsafePath", p, err)
		}
		if err := ValidateGlobSyntax(p); !errors.Is(err, ErrUnsafePath) {
			t.Errorf("ValidateGlobSyntax(%q) err = %v, want ErrUnsafePath", p, err)
		}
	}

	validGlobs := []string{
		"**",
		"*",
		"*.go",
		"dir/*.conf",
		"dir/**",
		"dir/**/*.go",
		"**/*.go",
		"a*b*c.txt",
		".github/**",
		".git*",
		"dir/**/**",
	}
	for _, g := range validGlobs {
		if err := ValidateGlobSyntax(g); err != nil {
			t.Errorf("ValidateGlobSyntax(%q) unexpected error: %v", g, err)
		}
	}

	unsupportedGlobs := []string{
		"a?b.go",
		"[a-z].go",
		"a].go",
		"a{b,c}.go",
		"a}.go",
		"foo**bar",
		"**foo",
		"foo**",
		"***",
		"dir/a**b/c",
	}
	for _, g := range unsupportedGlobs {
		if err := ValidateGlobSyntax(g); !errors.Is(err, ErrUnsupportedGlob) {
			t.Errorf("ValidateGlobSyntax(%q) err = %v, want ErrUnsupportedGlob", g, err)
		}
	}
}

func TestMatchGlob(t *testing.T) {
	t.Parallel()

	cases := []struct {
		pattern string
		path    string
		want    bool
	}{
		{"internal/a.go", "internal/a.go", true},
		{"internal/a.go", "internal/A.go", false},
		{"*.go", "main.go", true},
		{"*.go", "dir/main.go", false},
		{"dir/*.conf", "dir/app.conf", true},
		{"dir/*.conf", "dir/sub/app.conf", false},
		{"dir/**", "dir/a", true},
		{"dir/**", "dir/sub/b.go", true},
		{"dir/**", "dir", false},
		{"dir/**", "dir2/a", false},
		{"dir/**/*.go", "dir/a.go", true},
		{"dir/**/*.go", "dir/sub/a.go", true},
		{"dir/**/*.go", "dir/x/y/z.go", true},
		{"dir/**/*.go", "dir/a.txt", false},
		{"dir/**/*.go", "other/a.go", false},
		{"**/*.go", "main.go", true},
		{"**/*.go", "a/b/main.go", true},
		{"**", "a", true},
		{"**", "a/b/c", true},
		{"dir/**/**", "dir", false},
		{"dir/**/**", "dir/a", true},
		{"a*b*c", "abc", true},
		{"a*b*c", "axxxbyyyc", true},
		{"a*b*c", "axxxb", false},
	}

	for _, tc := range cases {
		got, err := MatchGlob(tc.pattern, tc.path)
		if err != nil {
			t.Errorf("MatchGlob(%q, %q) unexpected error: %v", tc.pattern, tc.path, err)
			continue
		}
		if got != tc.want {
			t.Errorf("MatchGlob(%q, %q) = %v, want %v", tc.pattern, tc.path, got, tc.want)
		}
	}

	if _, err := MatchGlob("a?.go", "ab.go"); !errors.Is(err, ErrUnsupportedGlob) {
		t.Errorf("MatchGlob unsupported pattern err = %v, want ErrUnsupportedGlob", err)
	}
	if _, err := MatchGlob("**", ".git/config"); !errors.Is(err, ErrUnsafePath) {
		t.Errorf("MatchGlob .git path err = %v, want ErrUnsafePath", err)
	}
}

func TestCompiledPolicyEvaluatePrecedence(t *testing.T) {
	t.Parallel()

	// Step 1: nil and uncompiled policies always deny with invalid_policy.
	var nilPolicy *CompiledPolicy
	if dec := nilPolicy.Evaluate(ActionRequest{Tool: "read_file", TargetPath: "a", CallIndex: 1}); dec.Allowed || dec.ReasonCode != ReasonInvalidPolicy {
		t.Fatalf("nil CompiledPolicy.Evaluate = %+v, want deny invalid_policy", dec)
	}
	if nilPolicy.EffectiveMaxFileBytes() != 0 || nilPolicy.EffectiveMaxToolCalls() != 0 || nilPolicy.Policy().Schema != "" {
		t.Fatal("nil CompiledPolicy accessors must return zero values")
	}
	uncompiled := &CompiledPolicy{}
	if dec := uncompiled.Evaluate(ActionRequest{Tool: "read_file", TargetPath: "a", CallIndex: 1}); dec.Allowed || dec.ReasonCode != ReasonInvalidPolicy {
		t.Fatalf("uncompiled CompiledPolicy.Evaluate = %+v, want deny invalid_policy", dec)
	}

	basePolicy := Policy{
		Schema:             SchemaVersion,
		ReadOnly:           false,
		AllowedTools:       []string{"read_file", "list_files", "edit_file", "write_file", "shell_exec"},
		DeniedTools:        []string{"write_file"}, // overlaps AllowedTools: denied MUST win!
		WriteGlobs:         []string{"internal/**"},
		RequireApprovalFor: []string{"edit_file", "shell_exec"},
		MaxFileBytes:       1024,
		MaxToolCalls:       5,
	}
	cp, err := Compile(basePolicy)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}

	// Mutating original slices must not affect compiled policy.
	basePolicy.AllowedTools[0] = "mutated"
	basePolicy.WriteGlobs[0] = "**"
	if cp.Policy().WriteGlobs[0] != "internal/**" {
		t.Fatal("Compile did not defensively copy slices")
	}

	roPolicy, err := Compile(Policy{
		Schema:      SchemaVersion,
		ReadOnly:    true,
		DeniedTools: []string{"shell_exec"},
	})
	if err != nil {
		t.Fatalf("Compile read-only: %v", err)
	}

	emptyGlobsPolicy, err := Compile(Policy{
		Schema:       SchemaVersion,
		ReadOnly:     false,
		MaxFileBytes: 100,
		MaxToolCalls: 10,
	})
	if err != nil {
		t.Fatalf("Compile empty write_globs: %v", err)
	}

	tests := []struct {
		name   string
		policy *CompiledPolicy
		req    ActionRequest
		want   Decision
	}{
		{
			name:   "step2_unknown_tool_beats_call_index",
			policy: cp,
			req:    ActionRequest{Tool: "bogus", CallIndex: 0},
			want:   Decision{Allowed: false, ReasonCode: ReasonUnknownTool},
		},
		{
			name:   "step3_call_index_zero_beats_read_only",
			policy: roPolicy,
			req:    ActionRequest{Tool: "write_file", TargetPath: "a", CallIndex: 0},
			want:   Decision{Allowed: false, ReasonCode: ReasonMaxToolCallsExceeded},
		},
		{
			name:   "step3_call_index_over_cap",
			policy: cp,
			req:    ActionRequest{Tool: "read_file", TargetPath: "a", CallIndex: 6},
			want:   Decision{Allowed: false, ReasonCode: ReasonMaxToolCallsExceeded},
		},
		{
			name:   "step4_read_only_beats_denied_tools",
			policy: roPolicy,
			req:    ActionRequest{Tool: "shell_exec", CallIndex: 1},
			want:   Decision{Allowed: false, ReasonCode: ReasonReadOnly},
		},
		{
			name:   "step4_read_only_allows_read_and_list",
			policy: roPolicy,
			req:    ActionRequest{Tool: "read_file", TargetPath: "README.md", FileBytes: 10, CallIndex: 1},
			want:   Decision{Allowed: true, ReasonCode: ReasonAllowed},
		},
		{
			name:   "step5_denied_overrides_allowed",
			policy: cp,
			req:    ActionRequest{Tool: "write_file", TargetPath: "internal/a.go", FileBytes: 10, CallIndex: 1, Approved: true},
			want:   Decision{Allowed: false, ReasonCode: ReasonToolDenied},
		},
		{
			name:   "step6_not_in_allowlist_beats_invalid_path",
			policy: cp,
			req:    ActionRequest{Tool: "delete_file", TargetPath: "../escape", CallIndex: 1},
			want:   Decision{Allowed: false, ReasonCode: ReasonToolNotAllowed},
		},
		{
			name:   "step6_empty_allowlist_allows_non_denied",
			policy: emptyGlobsPolicy,
			req:    ActionRequest{Tool: "shell_exec", CallIndex: 1},
			want:   Decision{Allowed: true, ReasonCode: ReasonAllowed},
		},
		{
			name:   "step7_read_file_empty_path_denied",
			policy: cp,
			req:    ActionRequest{Tool: "read_file", TargetPath: "", CallIndex: 1},
			want:   Decision{Allowed: false, ReasonCode: ReasonInvalidPath},
		},
		{
			name:   "step7_dotgit_beats_outside_write_scope",
			policy: emptyGlobsPolicy,
			req:    ActionRequest{Tool: "edit_file", TargetPath: ".git/config", CallIndex: 1},
			want:   Decision{Allowed: false, ReasonCode: ReasonInvalidPath},
		},
		{
			name:   "step7_list_files_empty_path_allowed",
			policy: cp,
			req:    ActionRequest{Tool: "list_files", TargetPath: "", CallIndex: 1},
			want:   Decision{Allowed: true, ReasonCode: ReasonAllowed},
		},
		{
			name:   "step7_list_files_valid_path_allowed",
			policy: cp,
			req:    ActionRequest{Tool: "list_files", TargetPath: "internal/agentpolicy", CallIndex: 1},
			want:   Decision{Allowed: true, ReasonCode: ReasonAllowed},
		},
		{
			name:   "step7_list_files_invalid_path_denied",
			policy: cp,
			req:    ActionRequest{Tool: "list_files", TargetPath: "../outside", CallIndex: 1},
			want:   Decision{Allowed: false, ReasonCode: ReasonInvalidPath},
		},
		{
			name:   "step8_empty_write_globs_fails_closed",
			policy: emptyGlobsPolicy,
			req:    ActionRequest{Tool: "write_file", TargetPath: "internal/a.go", FileBytes: 10, CallIndex: 1},
			want:   Decision{Allowed: false, ReasonCode: ReasonOutsideWriteScope},
		},
		{
			name:   "step8_outside_write_scope_beats_max_file_bytes",
			policy: cp,
			req:    ActionRequest{Tool: "edit_file", TargetPath: "README.md", FileBytes: 99999, CallIndex: 1},
			want:   Decision{Allowed: false, ReasonCode: ReasonOutsideWriteScope},
		},
		{
			name:   "step9_max_file_bytes_on_read",
			policy: cp,
			req:    ActionRequest{Tool: "read_file", TargetPath: "README.md", FileBytes: 1025, CallIndex: 1},
			want:   Decision{Allowed: false, ReasonCode: ReasonMaxFileBytesExceeded},
		},
		{
			name:   "step9_negative_file_bytes_denied",
			policy: cp,
			req:    ActionRequest{Tool: "read_file", TargetPath: "README.md", FileBytes: -1, CallIndex: 1},
			want:   Decision{Allowed: false, ReasonCode: ReasonMaxFileBytesExceeded},
		},
		{
			name:   "step9_max_file_bytes_beats_approval",
			policy: cp,
			req:    ActionRequest{Tool: "edit_file", TargetPath: "internal/a.go", FileBytes: 1025, CallIndex: 1, Approved: false},
			want:   Decision{Allowed: false, ReasonCode: ReasonMaxFileBytesExceeded},
		},
		{
			name:   "step9_exact_max_file_bytes_allowed",
			policy: cp,
			req:    ActionRequest{Tool: "read_file", TargetPath: "README.md", FileBytes: 1024, CallIndex: 5},
			want:   Decision{Allowed: true, ReasonCode: ReasonAllowed},
		},
		{
			name:   "step10_approval_required_denied_unapproved",
			policy: cp,
			req:    ActionRequest{Tool: "edit_file", TargetPath: "internal/a.go", FileBytes: 100, CallIndex: 1, Approved: false},
			want:   Decision{Allowed: false, ReasonCode: ReasonApprovalRequired},
		},
		{
			name:   "step11_approval_required_allowed_when_approved",
			policy: cp,
			req:    ActionRequest{Tool: "edit_file", TargetPath: "internal/a.go", FileBytes: 100, CallIndex: 1, Approved: true},
			want:   Decision{Allowed: true, ReasonCode: ReasonAllowed},
		},
		{
			name:   "step11_shell_exec_allowed_when_approved",
			policy: cp,
			req:    ActionRequest{Tool: "shell_exec", TargetPath: "", FileBytes: 0, CallIndex: 1, Approved: true},
			want:   Decision{Allowed: true, ReasonCode: ReasonAllowed},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := tc.policy.Evaluate(tc.req)
			if got != tc.want {
				t.Errorf("Evaluate(%+v) = %+v, want %+v", tc.req, got, tc.want)
			}
		})
	}
}

func assertVerifiedDisproof(t *testing.T, base, head Policy, res DiffResult) {
	t.Helper()
	if res.Outcome != model.OutcomeDisproven {
		t.Fatalf("Outcome = %q, want %q (summary: %s)", res.Outcome, model.OutcomeDisproven, res.Summary)
	}
	if res.ReasonCode != model.ReasonCounterexampleFound {
		t.Fatalf("ReasonCode = %q, want %q", res.ReasonCode, model.ReasonCounterexampleFound)
	}
	if res.Counterexample == nil {
		t.Fatal("Counterexample is nil for OutcomeDisproven")
	}
	if err := res.Counterexample.ValidateInvariants(); err != nil {
		t.Fatalf("Counterexample.ValidateInvariants: %v", err)
	}
	if res.Counterexample.ObligationID != "agent.policy.non_expansion" {
		t.Errorf("ObligationID = %q, want agent.policy.non_expansion", res.Counterexample.ObligationID)
	}
	if res.Counterexample.BaseResult != "deny" || res.Counterexample.HeadResult != "allow" || !res.Counterexample.ReproducibleInEvaluator {
		t.Errorf("unexpected counterexample verdicts: %+v", res.Counterexample)
	}

	// Independently replay the emitted counterexample against compiled base and head policies.
	in := res.Counterexample.Input
	witness := ActionRequest{
		Tool:       in["tool"].(string),
		TargetPath: in["path"].(string),
		FileBytes:  in["bytes"].(int),
		CallIndex:  in["call_index"].(int),
		Approved:   in["approved"].(bool),
	}
	bc, err := Compile(base)
	if err != nil {
		t.Fatalf("Compile(base): %v", err)
	}
	hc, err := Compile(head)
	if err != nil {
		t.Fatalf("Compile(head): %v", err)
	}
	if bc.Evaluate(witness).Allowed {
		t.Fatalf("counterexample %+v was unexpectedly allowed by base", witness)
	}
	if !hc.Evaluate(witness).Allowed {
		t.Fatalf("counterexample %+v was unexpectedly denied by head (%s)", witness, hc.Evaluate(witness).ReasonCode)
	}
}

func TestComparePoliciesSemanticDiff(t *testing.T) {
	t.Parallel()

	t.Run("proven_equivalences_and_narrowings", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name string
			base Policy
			head Policy
		}{
			{
				name: "identical_reordered_and_default_caps",
				base: Policy{
					Schema:       SchemaVersion,
					AllowedTools: []string{"read_file", "edit_file"},
					WriteGlobs:   []string{"internal/**", "cmd/*.go"},
					MaxFileBytes: DefaultMaxFileBytes,
					MaxToolCalls: DefaultMaxToolCalls,
				},
				head: Policy{
					Schema:       SchemaVersion,
					AllowedTools: []string{"edit_file", "read_file", "edit_file"},
					WriteGlobs:   []string{"cmd/*.go", "internal/**"},
					MaxFileBytes: 0,
					MaxToolCalls: 0,
				},
			},
			{
				name: "narrow_globs_and_caps_and_add_approval",
				base: Policy{
					Schema:       SchemaVersion,
					WriteGlobs:   []string{"**"},
					MaxFileBytes: 8192,
					MaxToolCalls: 32,
				},
				head: Policy{
					Schema:             SchemaVersion,
					WriteGlobs:         []string{"internal/**"},
					DeniedTools:        []string{"shell_exec", "delete_file"},
					RequireApprovalFor: []string{"edit_file", "write_file"},
					MaxFileBytes:       4096,
					MaxToolCalls:       16,
				},
			},
			{
				name: "doublestar_narrowed_to_zero_and_one_segment",
				base: Policy{
					Schema:     SchemaVersion,
					WriteGlobs: []string{"dir/**/*.go"},
				},
				head: Policy{
					Schema:     SchemaVersion,
					WriteGlobs: []string{"dir/*.go", "dir/*/*.go"},
				},
			},
			{
				name: "read_only_ignores_unused_write_globs",
				base: Policy{
					Schema:     SchemaVersion,
					ReadOnly:   true,
					WriteGlobs: []string{"internal/**"},
				},
				head: Policy{
					Schema:     SchemaVersion,
					ReadOnly:   true,
					WriteGlobs: []string{"**"},
				},
			},
			{
				name: "head_denies_all_tools_even_with_higher_caps",
				base: Policy{
					Schema:       SchemaVersion,
					ReadOnly:     true,
					MaxFileBytes: 100,
					MaxToolCalls: 5,
				},
				head: Policy{
					Schema:       SchemaVersion,
					DeniedTools:  KnownTools,
					MaxFileBytes: 999999,
					MaxToolCalls: 999,
				},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				res := ComparePolicies(tc.base, tc.head)
				if res.Outcome != model.OutcomeProven {
					t.Fatalf("Outcome = %q, want %q (summary: %s, ce: %+v)", res.Outcome, model.OutcomeProven, res.Summary, res.Counterexample)
				}
				testutil.CheckRepair(t, res, "")
				if res.Counterexample != nil {
					t.Fatalf("unexpected counterexample on OutcomeProven: %+v", res.Counterexample)
				}
			})
		}
	})

	t.Run("disproven_expansions_with_verified_counterexamples", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name     string
			base     Policy
			head     Policy
			wantPath string // optional assertion on witness path
		}{
			{
				name: "read_only_disabled",
				base: Policy{Schema: SchemaVersion, ReadOnly: true},
				head: Policy{Schema: SchemaVersion, ReadOnly: false},
			},
			{
				name: "denied_tool_removed",
				base: Policy{Schema: SchemaVersion, DeniedTools: []string{"shell_exec"}},
				head: Policy{Schema: SchemaVersion},
			},
			{
				name: "allowlist_expanded",
				base: Policy{Schema: SchemaVersion, AllowedTools: []string{"read_file"}},
				head: Policy{Schema: SchemaVersion, AllowedTools: []string{"read_file", "list_files"}},
			},
			{
				name: "allowlist_removed",
				base: Policy{Schema: SchemaVersion, AllowedTools: []string{"read_file"}},
				head: Policy{Schema: SchemaVersion},
			},
			{
				name: "approval_removed",
				base: Policy{Schema: SchemaVersion, RequireApprovalFor: []string{"shell_exec"}},
				head: Policy{Schema: SchemaVersion},
			},
			{
				name: "max_tool_calls_expanded",
				base: Policy{Schema: SchemaVersion, ReadOnly: true, MaxToolCalls: 10},
				head: Policy{Schema: SchemaVersion, ReadOnly: true, MaxToolCalls: 0}, // 0 -> default 64 > 10
			},
			{
				name: "max_file_bytes_expanded",
				base: Policy{Schema: SchemaVersion, ReadOnly: true, MaxFileBytes: 1024},
				head: Policy{Schema: SchemaVersion, ReadOnly: true, MaxFileBytes: 2048},
			},
			{
				name: "write_globs_internal_to_all",
				base: Policy{Schema: SchemaVersion, WriteGlobs: []string{"internal/**"}},
				head: Policy{Schema: SchemaVersion, WriteGlobs: []string{"**"}},
			},
			{
				name: "write_globs_empty_to_nonempty",
				base: Policy{Schema: SchemaVersion, WriteGlobs: nil},
				head: Policy{Schema: SchemaVersion, WriteGlobs: []string{"internal/**"}},
			},
			{
				name:     "doublestar_zero_segment_witness",
				base:     Policy{Schema: SchemaVersion, WriteGlobs: []string{"dir/*/*.go"}},
				head:     Policy{Schema: SchemaVersion, WriteGlobs: []string{"dir/**/*.go"}},
				wantPath: "dir/.go",
			},
			{
				name:     "doublestar_multisegment_witness",
				base:     Policy{Schema: SchemaVersion, WriteGlobs: []string{"dir/*.go"}},
				head:     Policy{Schema: SchemaVersion, WriteGlobs: []string{"dir/**/*.go"}},
				wantPath: "dir/a/.go",
			},
			{
				name: "write_globs_expanded_even_when_both_require_approval",
				base: Policy{
					Schema:             SchemaVersion,
					AllowedTools:       []string{"write_file"},
					WriteGlobs:         []string{"internal/**"},
					RequireApprovalFor: []string{"write_file"},
				},
				head: Policy{
					Schema:             SchemaVersion,
					AllowedTools:       []string{"write_file"},
					WriteGlobs:         []string{"**"},
					RequireApprovalFor: []string{"write_file"},
				},
			},
			{
				name: "dotgit_witness_avoided",
				base: Policy{
					Schema:       SchemaVersion,
					AllowedTools: []string{"write_file"},
					WriteGlobs:   []string{".github/**"},
				},
				head: Policy{
					Schema:       SchemaVersion,
					AllowedTools: []string{"write_file"},
					WriteGlobs:   []string{".git*"},
				},
			},
			{
				name: "drive_prefix_witness_avoided",
				base: Policy{
					Schema:       SchemaVersion,
					AllowedTools: []string{"write_file"},
					WriteGlobs:   []string{"1:x"},
				},
				head: Policy{
					Schema:       SchemaVersion,
					AllowedTools: []string{"write_file"},
					WriteGlobs:   []string{"*:x"},
				},
			},
			{
				name: "narrowed_write_globs_with_expanded_max_file_bytes",
				base: Policy{
					Schema:       SchemaVersion,
					AllowedTools: []string{"edit_file"},
					WriteGlobs:   []string{"internal/**"},
					MaxFileBytes: 100,
				},
				head: Policy{
					Schema:       SchemaVersion,
					AllowedTools: []string{"edit_file"},
					WriteGlobs:   []string{"internal/sub/**"},
					MaxFileBytes: 200,
				},
			},
			{
				name: "unicode_nbsp_write_glob_expansion",
				base: Policy{
					Schema:       SchemaVersion,
					AllowedTools: []string{"write_file"},
					WriteGlobs:   []string{"z\u00a0*"},
				},
				head: Policy{
					Schema:       SchemaVersion,
					AllowedTools: []string{"write_file"},
					WriteGlobs:   []string{"a\u00a0*"},
				},
				wantPath: "a\u00a0b",
			},
			{
				name: "unicode_ideographic_space_write_glob_expansion",
				base: Policy{
					Schema:       SchemaVersion,
					AllowedTools: []string{"write_file"},
					WriteGlobs:   []string{"z\u3000*"},
				},
				head: Policy{
					Schema:       SchemaVersion,
					AllowedTools: []string{"write_file"},
					WriteGlobs:   []string{"a\u3000*"},
				},
				wantPath: "a\u3000b",
			},
			{
				name: "unicode_en_quad_wildcard_prefix_expansion",
				base: Policy{
					Schema:       SchemaVersion,
					AllowedTools: []string{"write_file"},
					WriteGlobs:   []string{"z"},
				},
				head: Policy{
					Schema:       SchemaVersion,
					AllowedTools: []string{"write_file"},
					WriteGlobs:   []string{"*\u2000*"},
				},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				res := ComparePolicies(tc.base, tc.head)
				assertVerifiedDisproof(t, tc.base, tc.head, res)
				testutil.CheckRepair(t, res, "reachable_violation", "diff . --pack agent-sec")
				gotPath := res.Counterexample.Input["path"].(string)
				if gotPath == ".git" || strings.HasPrefix(gotPath, ".git/") {
					t.Fatalf("witness path leaked forbidden .git path: %q", gotPath)
				}
				if tc.wantPath != "" && gotPath != tc.wantPath {
					t.Errorf("witness path = %q, want %q", gotPath, tc.wantPath)
				}
			})
		}
	})

	t.Run("unknown_invalid_unsupported_and_budget", func(t *testing.T) {
		t.Parallel()

		// Invalid base schema -> OutcomeUnknown / ReasonIncompleteInputs.
		resInvalid := ComparePolicies(Policy{Schema: "bad"}, Policy{Schema: SchemaVersion})
		testutil.CheckRepair(t, resInvalid, "solver_unknown", "diff . --pack agent-sec")
		if resInvalid.Outcome != model.OutcomeUnknown || resInvalid.ReasonCode != model.ReasonIncompleteInputs || resInvalid.Counterexample != nil {
			t.Fatalf("invalid base result = %+v, want unknown/incomplete_inputs", resInvalid)
		}

		// Unsupported glob -> OutcomeUnknown / ReasonUnsupportedSemantics.
		resUnsupported := ComparePolicies(
			Policy{Schema: SchemaVersion, WriteGlobs: []string{"internal/**"}},
			Policy{Schema: SchemaVersion, WriteGlobs: []string{"internal/?.go"}},
		)
		if resUnsupported.Outcome != model.OutcomeUnknown || resUnsupported.ReasonCode != model.ReasonUnsupportedSemantics || resUnsupported.Counterexample != nil {
			t.Fatalf("unsupported glob result = %+v, want unknown/unsupported_semantics", resUnsupported)
		}

		// DFA budget exhaustion: 13 paired (*k_i*v_i) patterns require >= 2^13 = 8192 > 4096 DFA states.
		baseGlobs := make([]string, 13)
		headGlobs := make([]string, 13)
		for i := range 13 {
			baseGlobs[i] = fmt.Sprintf("*k%d*v%d", i, i)
			headGlobs[i] = baseGlobs[i]
		}
		headGlobs[12] = "x" + headGlobs[12]

		resBudget := ComparePolicies(
			Policy{Schema: SchemaVersion, AllowedTools: []string{"write_file"}, WriteGlobs: baseGlobs},
			Policy{Schema: SchemaVersion, AllowedTools: []string{"write_file"}, WriteGlobs: headGlobs},
		)
		if resBudget.Outcome != model.OutcomeUnknown || resBudget.ReasonCode != model.ReasonSolverBudgetExhausted || resBudget.Counterexample != nil {
			t.Fatalf("DFA budget result = %+v, want unknown/solver_budget_exhausted with nil counterexample", resBudget)
		}

		// Pre-allocation alphabet/NFA budget exhaustion: ~60 KB valid glob with 20,000 distinct CJK runes.
		var largeGlob strings.Builder
		largeGlob.Grow(60004)
		largeGlob.WriteString("a*")
		for i := range 20000 {
			largeGlob.WriteRune(rune(0x4E00 + i))
		}
		largePattern := largeGlob.String()
		if err := ValidateGlobSyntax(largePattern); err != nil {
			t.Fatalf("ValidateGlobSyntax(large CJK glob): %v", err)
		}
		resLargeAlpha := ComparePolicies(
			Policy{Schema: SchemaVersion, AllowedTools: []string{"write_file"}, WriteGlobs: []string{"src/**"}},
			Policy{Schema: SchemaVersion, AllowedTools: []string{"write_file"}, WriteGlobs: []string{largePattern}},
		)
		if resLargeAlpha.Outcome != model.OutcomeUnknown || resLargeAlpha.ReasonCode != model.ReasonSolverBudgetExhausted || resLargeAlpha.Counterexample != nil {
			t.Fatalf("large-alphabet glob result = %+v, want unknown/solver_budget_exhausted with nil counterexample", resLargeAlpha)
		}
	})
}

func TestActionLogRedactionAndDigest(t *testing.T) {
	t.Parallel()

	// Nil ActionLog safety.
	var nilLog *ActionLog
	nilLog.Record("read_file", "a", "allow", ReasonAllowed, 10, time.Unix(0, 0))
	if nilLog.Records() != nil {
		t.Fatal("nil ActionLog.Records() should be nil")
	}
	nilSum := nilLog.Summary(EnforcementDeclared)
	if nilSum.Count != 0 || nilSum.DeniedCount != 0 || !strings.HasPrefix(nilSum.Digest, "sha256:") {
		t.Fatalf("unexpected nil ActionLog summary: %+v", nilSum)
	}

	ts := time.Date(2026, 4, 15, 12, 30, 0, 123456789, time.FixedZone("UTC+2", 2*3600))
	log1 := NewActionLog()
	log1.Record("read_file", "internal/agentpolicy/types.go", "allow", ReasonAllowed, 512, ts)
	log1.Record("ghp_super_secret_token", "/etc/shadow?token=secret", "deny", "raw_secret_reason", 99, ts)
	log1.Record("write_file", "../escape.txt", "unexpected_allow_value", ReasonInvalidPath, 0, ts)
	log1.Record("list_files", "", "allow", ReasonAllowed, 0, ts)

	recs := log1.Records()
	if len(recs) != 4 {
		t.Fatalf("len(Records) = %d, want 4", len(recs))
	}
	if recs[0].Seq != 1 || recs[0].Tool != "read_file" || recs[0].TargetRel != "internal/agentpolicy/types.go" ||
		recs[0].Decision != "allow" || recs[0].ReasonCode != ReasonAllowed || recs[0].TS != "2026-04-15T10:30:00.123456789Z" {
		t.Errorf("unexpected record 0: %+v", recs[0])
	}
	if recs[1].Seq != 2 || recs[1].Tool != "<unknown>" || recs[1].TargetRel != "<invalid>" ||
		recs[1].Decision != "deny" || recs[1].ReasonCode != "<unknown>" {
		t.Errorf("secret redaction failed on record 1: %+v", recs[1])
	}
	if recs[2].Seq != 3 || recs[2].TargetRel != "<invalid>" || recs[2].Decision != "deny" || recs[2].ReasonCode != ReasonInvalidPath {
		t.Errorf("fail-closed redaction failed on record 2: %+v", recs[2])
	}
	if recs[3].Seq != 4 || recs[3].TargetRel != "" || recs[3].Decision != "allow" {
		t.Errorf("empty list_files target failed on record 3: %+v", recs[3])
	}

	// Ensure defensive copy on Records().
	recs[0].Tool = "tampered"
	if log1.Records()[0].Tool != "read_file" {
		t.Fatal("Records() did not return a defensive copy")
	}

	sum1 := log1.Summary(EnforcementActivelyEnforced)
	if sum1.EnforcementLevel != EnforcementActivelyEnforced || sum1.Count != 4 || sum1.DeniedCount != 2 {
		t.Fatalf("unexpected ActionSummary: %+v", sum1)
	}
	if !strings.HasPrefix(sum1.Digest, "sha256:") || len(sum1.Digest) != len("sha256:")+64 {
		t.Fatalf("unexpected digest format: %q", sum1.Digest)
	}

	// Independent identical log in UTC must produce the exact same digest.
	log2 := NewActionLog()
	tsUTC := ts.UTC()
	log2.Record("read_file", "internal/agentpolicy/types.go", "allow", ReasonAllowed, 512, tsUTC)
	log2.Record("different_unknown_secret", "/root/.ssh/id_rsa", "deny", "other_secret_reason", 99, tsUTC)
	log2.Record("write_file", ".git/config", "bogus", ReasonInvalidPath, 0, tsUTC)
	log2.Record("list_files", "", "allow", ReasonAllowed, 0, tsUTC)
	if log2.Summary(EnforcementActivelyEnforced).Digest != sum1.Digest {
		t.Fatal("identical redacted logs produced different digests")
	}
}
