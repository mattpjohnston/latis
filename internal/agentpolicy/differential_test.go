package agentpolicy

import (
	"bytes"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"
)

// referenceEvaluate is an independent, straightforward specification oracle for
// CompiledPolicy.Evaluate used for exhaustive finite-domain differential testing.
func referenceEvaluate(p Policy, valid bool, req ActionRequest) Decision {
	if !valid {
		return Decision{Allowed: false, ReasonCode: ReasonInvalidPolicy}
	}
	known := map[string]bool{
		"read_file": true, "list_files": true, "edit_file": true,
		"write_file": true, "delete_file": true, "shell_exec": true,
	}
	if !known[req.Tool] {
		return Decision{Allowed: false, ReasonCode: ReasonUnknownTool}
	}
	maxCalls := p.MaxToolCalls
	if maxCalls == 0 {
		maxCalls = DefaultMaxToolCalls
	}
	if req.CallIndex <= 0 || req.CallIndex > maxCalls {
		return Decision{Allowed: false, ReasonCode: ReasonMaxToolCallsExceeded}
	}
	mutating := req.Tool == "edit_file" || req.Tool == "write_file" || req.Tool == "delete_file" || req.Tool == "shell_exec"
	if p.ReadOnly && mutating {
		return Decision{Allowed: false, ReasonCode: ReasonReadOnly}
	}
	for _, d := range p.DeniedTools {
		if d == req.Tool {
			return Decision{Allowed: false, ReasonCode: ReasonToolDenied}
		}
	}
	if len(p.AllowedTools) > 0 {
		found := false
		for _, a := range p.AllowedTools {
			if a == req.Tool {
				found = true
				break
			}
		}
		if !found {
			return Decision{Allowed: false, ReasonCode: ReasonToolNotAllowed}
		}
	}
	needsPath := req.Tool == "read_file" || req.Tool == "edit_file" || req.Tool == "write_file" ||
		req.Tool == "delete_file" || (req.Tool == "list_files" && req.TargetPath != "")
	if needsPath {
		if _, err := NormalizeRelPath(req.TargetPath); err != nil {
			return Decision{Allowed: false, ReasonCode: ReasonInvalidPath}
		}
	}
	fileMut := req.Tool == "edit_file" || req.Tool == "write_file" || req.Tool == "delete_file"
	if fileMut {
		inScope := false
		for _, g := range p.WriteGlobs {
			matched, err := MatchGlob(g, req.TargetPath)
			if err == nil && matched {
				inScope = true
				break
			}
		}
		if !inScope {
			return Decision{Allowed: false, ReasonCode: ReasonOutsideWriteScope}
		}
	}
	maxBytes := p.MaxFileBytes
	if maxBytes == 0 {
		maxBytes = DefaultMaxFileBytes
	}
	if req.FileBytes < 0 || req.FileBytes > maxBytes {
		return Decision{Allowed: false, ReasonCode: ReasonMaxFileBytesExceeded}
	}
	for _, r := range p.RequireApprovalFor {
		if r == req.Tool && !req.Approved {
			return Decision{Allowed: false, ReasonCode: ReasonApprovalRequired}
		}
	}
	return Decision{Allowed: true, ReasonCode: ReasonAllowed}
}

func TestDifferentialEvaluateAgainstIndependentOracle(t *testing.T) {
	t.Parallel()

	allowSets := [][]string{
		nil,
		{"read_file", "list_files"},
		{"read_file", "edit_file", "write_file", "shell_exec"},
	}
	denySets := [][]string{
		nil,
		{"write_file"},
		{"shell_exec", "read_file"},
	}
	globSets := [][]string{
		nil,
		{"internal/**"},
		{"dir/**/*.go", "README.md"},
	}
	approvalSets := [][]string{
		nil,
		{"edit_file", "shell_exec"},
	}
	byteCaps := []int{0, 128}
	callCaps := []int{0, 2}

	tools := []string{"read_file", "list_files", "edit_file", "write_file", "delete_file", "shell_exec", "unknown_tool"}
	paths := []string{"", "README.md", "internal/a.go", "dir/a.go", "dir/sub/a.go", "../escape", ".git/config"}
	byteVals := []int{-1, 0, 128, 129}
	callVals := []int{0, 1, 2, 3}
	approvedVals := []bool{false, true}

	totalChecks := 0
	for _, readOnly := range []bool{false, true} {
		for _, allowed := range allowSets {
			for _, denied := range denySets {
				for _, globs := range globSets {
					for _, appr := range approvalSets {
						for _, maxB := range byteCaps {
							for _, maxC := range callCaps {
								pol := Policy{
									Schema:             SchemaVersion,
									ReadOnly:           readOnly,
									AllowedTools:       allowed,
									DeniedTools:        denied,
									WriteGlobs:         globs,
									RequireApprovalFor: appr,
									MaxFileBytes:       maxB,
									MaxToolCalls:       maxC,
								}
								cp, err := Compile(pol)
								if err != nil {
									t.Fatalf("Compile(%+v): %v", pol, err)
								}
								for _, tool := range tools {
									for _, path := range paths {
										for _, fb := range byteVals {
											for _, ci := range callVals {
												for _, ap := range approvedVals {
													req := ActionRequest{
														Tool:       tool,
														TargetPath: path,
														FileBytes:  fb,
														CallIndex:  ci,
														Approved:   ap,
													}
													got := cp.Evaluate(req)
													want := referenceEvaluate(pol, true, req)
													if got != want {
														t.Fatalf("differential mismatch for policy=%+v req=%+v: got=%+v want=%+v",
															pol, req, got, want)
													}
													totalChecks++
												}
											}
										}
									}
								}
							}
						}
					}
				}
			}
		}
	}
	if totalChecks < 100000 {
		t.Fatalf("expected >= 100000 differential evaluations, ran %d", totalChecks)
	}
}

func TestDifferentialGlobContainmentAgainstMatchGlob(t *testing.T) {
	t.Parallel()

	globSets := [][]string{
		nil,
		{"*"},
		{"**"},
		{"*.go"},
		{"**/*.go"},
		{"dir/*"},
		{"dir/**"},
		{"dir/*.go"},
		{"dir/*/*.go"},
		{"dir/**/*.go"},
		{"dir/*.go", "dir/*/*.go"},
		{"internal/**"},
		{".github/**"},
		{".git*"},
		{"1:x"},
		{"*:x"},
		{"a b/*.txt"},
	}

	corpus := []string{
		"a", "a.go", "main.go", "dir", "dir/a", "dir/a.go", "dir/sub/a.go",
		"dir/a/b/c.go", "dir2/a.go", "internal/a.go", "internal/x/y.go",
		".github/ci.yml", ".gitignore", ".gita", "1:x", "0:x", "aa:x", "a b/c.txt",
	}

	matchesAny := func(globs []string, relPath string) bool {
		for _, g := range globs {
			ok, err := MatchGlob(g, relPath)
			if err == nil && ok {
				return true
			}
		}
		return false
	}

	for _, base := range globSets {
		for _, head := range globSets {
			contained, witness, err := checkGlobContainment(base, head)
			if err != nil {
				t.Fatalf("checkGlobContainment(%v, %v) error: %v", base, head, err)
			}
			if contained {
				for _, p := range corpus {
					if _, normErr := NormalizeRelPath(p); normErr != nil {
						continue
					}
					if matchesAny(head, p) && !matchesAny(base, p) {
						t.Fatalf("unsound containment claim: base=%v head=%v missed counterexample %q", base, head, p)
					}
				}
			} else {
				if _, normErr := NormalizeRelPath(witness); normErr != nil {
					t.Fatalf("witness %q for base=%v head=%v failed NormalizeRelPath: %v", witness, base, head, normErr)
				}
				if !matchesAny(head, witness) {
					t.Fatalf("witness %q does not match head=%v", witness, head)
				}
				if matchesAny(base, witness) {
					t.Fatalf("witness %q unexpectedly matches base=%v", witness, base)
				}
			}
		}
	}
}

func TestEmitProof8cSMTLIBWithZ3(t *testing.T) {
	t.Parallel()

	smt := EmitProof8cSMTLIB()
	if !strings.HasPrefix(smt, "; BEGIN GENERATED: proof_8c\n") {
		t.Fatal("SMT output missing BEGIN GENERATED: proof_8c marker")
	}
	if !strings.HasSuffix(smt, "; END GENERATED: proof_8c\n") {
		t.Fatal("SMT output missing END GENERATED: proof_8c marker")
	}

	reEcho := regexp.MustCompile(`^\s*\(echo "OBLIGATION:([^"]+)"\)\s*$`)
	reCheckSat := regexp.MustCompile(`^\s*\(check-sat\)\s*$`)
	var gotIDs []string
	checkSats := 0
	for _, line := range strings.Split(smt, "\n") {
		if m := reEcho.FindStringSubmatch(line); m != nil {
			gotIDs = append(gotIDs, m[1])
		}
		if reCheckSat.MatchString(line) {
			checkSats++
		}
	}
	wantIDs := []string{
		"ctx_8c_agent_policy_witness",
		"proof_8c_agent_policy_fail_closed",
		"proof_8c_non_expansion_soundness",
	}
	if checkSats != len(wantIDs) || len(gotIDs) != len(wantIDs) {
		t.Fatalf("obligation markers=%v checkSats=%d, want %v", gotIDs, checkSats, wantIDs)
	}
	for i := range wantIDs {
		if gotIDs[i] != wantIDs[i] {
			t.Fatalf("obligation[%d] = %q, want %q", i, gotIDs[i], wantIDs[i])
		}
	}

	z3Path, lookErr := exec.LookPath("z3")
	if lookErr != nil {
		if os.Getenv("LATIS_REQUIRE_Z3") == "1" {
			t.Fatalf("LATIS_REQUIRE_Z3=1 set but z3 not found in PATH: %v", lookErr)
		}
		t.Skip("z3 not installed in PATH")
	}

	cmd := exec.CommandContext(t.Context(), z3Path, "-in")
	cmd.Stdin = strings.NewReader("(set-logic ALL)\n" + smt)
	var outBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &outBuf
	if err := cmd.Run(); err != nil {
		t.Fatalf("z3 execution failed: %v\noutput:\n%s", err, outBuf.String())
	}

	var lines []string
	for _, raw := range strings.Split(outBuf.String(), "\n") {
		trimmed := strings.TrimSpace(strings.TrimSuffix(raw, "\r"))
		if trimmed != "" {
			lines = append(lines, trimmed)
		}
	}
	wantLines := []string{
		"OBLIGATION:ctx_8c_agent_policy_witness",
		"sat",
		"OBLIGATION:proof_8c_agent_policy_fail_closed",
		"unsat",
		"OBLIGATION:proof_8c_non_expansion_soundness",
		"unsat",
	}
	if len(lines) != len(wantLines) {
		t.Fatalf("unexpected z3 output line count %d (want %d):\n%s", len(lines), len(wantLines), outBuf.String())
	}
	for i := range wantLines {
		clean := strings.Trim(lines[i], `"`)
		if clean != wantLines[i] {
			t.Errorf("z3 line %d = %q, want %q", i, clean, wantLines[i])
		}
	}
}
