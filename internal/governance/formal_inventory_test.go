package governance_test

import (
	"bufio"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

type formalObligation struct {
	id          string
	kind        string
	expected    string
	ownerSource string
	ownerTest   string
}

func loadFormalInventory(t *testing.T, path string) []formalObligation {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("open formal inventory %s: %v", path, err)
	}
	defer func() { _ = f.Close() }()

	var out []formalObligation
	seen := map[string]bool{}
	sc := bufio.NewScanner(f)
	lineNum := 0
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		lineNum++
		cols := strings.Split(line, "\t")
		if lineNum == 1 && cols[0] == "id" {
			continue
		}
		if len(cols) != 5 {
			t.Fatalf("%s:%d: expected 5 tab-separated columns, got %d", path, lineNum, len(cols))
		}
		o := formalObligation{
			id:          cols[0],
			kind:        cols[1],
			expected:    cols[2],
			ownerSource: cols[3],
			ownerTest:   cols[4],
		}
		if o.id == "" || o.ownerSource == "" || o.ownerTest == "" {
			t.Fatalf("%s:%d: empty required field in %+v", path, lineNum, o)
		}
		if seen[o.id] {
			t.Fatalf("%s:%d: duplicate obligation id %q", path, lineNum, o.id)
		}
		seen[o.id] = true
		switch o.kind {
		case "property", "exclusion":
			if o.expected != "unsat" {
				t.Fatalf("%s:%d: %s obligation %q must expect unsat, got %q", path, lineNum, o.kind, o.id, o.expected)
			}
		case "context":
			if o.expected != "sat" {
				t.Fatalf("%s:%d: context obligation %q must expect sat, got %q", path, lineNum, o.id, o.expected)
			}
		default:
			t.Fatalf("%s:%d: invalid obligation kind %q for %q", path, lineNum, o.kind, o.id)
		}
		out = append(out, o)
	}
	if err := sc.Err(); err != nil {
		t.Fatalf("scan formal inventory %s: %v", path, err)
	}
	return out
}

func TestFormalObligationInventoryMatchesSpec(t *testing.T) {
	t.Parallel()
	root := findRepoRoot(t)
	inventoryPath := filepath.Join(root, "formal", "obligations.tsv")
	specPath := filepath.Join(root, "formal", "policy_invariants.smt2")

	obligations := loadFormalInventory(t, inventoryPath)
	if len(obligations) < 41 {
		t.Fatalf("expected at least 41 named formal obligations, got %d", len(obligations))
	}

	requiredKinds := map[string]string{
		"ctx_1_profile_witnesses":              "context",
		"proof_1a":                             "property",
		"proof_1a_strict_rsa_exclusion":        "exclusion",
		"proof_1a_strict_ecdsa_exclusion":      "exclusion",
		"proof_1b":                             "property",
		"proof_1c":                             "property",
		"proof_1d":                             "property",
		"ctx_2_compat_witnesses":               "context",
		"proof_2a":                             "property",
		"proof_2b":                             "property",
		"ctx_3_audit_witnesses":                "context",
		"proof_3a":                             "property",
		"proof_3b":                             "property",
		"proof_3c":                             "property",
		"ctx_4_skip_witness":                   "context",
		"proof_4":                              "property",
		"ctx_5_challenger_witness":             "context",
		"proof_5":                              "property",
		"ctx_6_fleet_witnesses":                "context",
		"proof_6a":                             "property",
		"proof_6b":                             "property",
		"proof_6c":                             "property",
		"proof_6f":                             "property",
		"proof_6g":                             "property",
		"proof_6d":                             "property",
		"proof_6e":                             "property",
		"ctx_7_pack_hardening_witnesses":       "context",
		"proof_7a":                             "property",
		"proof_7b":                             "property",
		"proof_7c":                             "property",
		"ctx_8b_receipt_witness":               "context",
		"proof_8b_receipt_acceptance":          "property",
		"proof_8b_antidrift_monotonicity":      "property",
		"ctx_8a_pack_agentsec_witness":         "context",
		"proof_8a_pack_semilattice":            "property",
		"ctx_8c_agent_policy_witness":          "context",
		"proof_8c_agent_policy_fail_closed":    "property",
		"proof_8c_non_expansion_soundness":     "property",
		"ctx_9_proof_gate_witness":             "context",
		"proof_9a_cert_verdict_soundness":      "property",
		"proof_9b_sshd_lattice_non_regression": "property",
	}
	var propCount, exclCount, ctxCount int
	gotIDs := make([]string, len(obligations))
	gotKinds := make(map[string]string, len(obligations))
	for i, o := range obligations {
		gotIDs[i] = o.id
		gotKinds[o.id] = o.kind
		switch o.kind {
		case "property":
			propCount++
		case "exclusion":
			exclCount++
		case "context":
			ctxCount++
		}
		for _, rel := range []string{o.ownerSource, o.ownerTest} {
			if _, err := os.Stat(filepath.Join(root, filepath.FromSlash(rel))); err != nil {
				t.Errorf("obligation %q references missing file %q: %v", o.id, rel, err)
			}
		}
	}
	if propCount < 28 || exclCount < 2 || ctxCount < 11 {
		t.Fatalf("expected at least 28 property, 2 exclusion, 11 context obligations; got property=%d exclusion=%d context=%d", propCount, exclCount, ctxCount)
	}
	for req, wantKind := range requiredKinds {
		gotKind, ok := gotKinds[req]
		if !ok {
			t.Errorf("formal inventory missing required obligation %q", req)
		} else if gotKind != wantKind {
			t.Errorf("formal inventory obligation %q has kind %q, want %q", req, gotKind, wantKind)
		}
	}

	specBytes, err := os.ReadFile(specPath)
	if err != nil {
		t.Fatalf("read %s: %v", specPath, err)
	}
	reEcho := regexp.MustCompile(`^\s*\(echo "OBLIGATION:([^"]+)"\)\s*$`)
	reCheckSat := regexp.MustCompile(`^\s*\(check-sat\)\s*$`)

	var markerIDs []string
	checkSatCount := 0
	pendingEcho := false
	for idx, rawLine := range strings.Split(string(specBytes), "\n") {
		line := strings.TrimRight(rawLine, "\r")
		if m := reEcho.FindStringSubmatch(line); m != nil {
			if pendingEcho {
				t.Fatalf("policy_invariants.smt2:%d: consecutive OBLIGATION echo without (check-sat)", idx+1)
			}
			markerIDs = append(markerIDs, m[1])
			pendingEcho = true
			continue
		}
		if reCheckSat.MatchString(line) {
			checkSatCount++
			if !pendingEcho {
				t.Fatalf("policy_invariants.smt2:%d: (check-sat) missing preceding (echo \"OBLIGATION:<id>\")", idx+1)
			}
			pendingEcho = false
		}
	}
	if pendingEcho {
		t.Fatal("policy_invariants.smt2: trailing OBLIGATION echo without (check-sat)")
	}
	if checkSatCount != len(obligations) {
		t.Fatalf("spec has %d (check-sat) calls, inventory has %d rows", checkSatCount, len(obligations))
	}
	if !slices.Equal(markerIDs, gotIDs) {
		t.Fatalf("spec OBLIGATION markers do not match inventory order:\nmarkers=%v\ninventory=%v", markerIDs, gotIDs)
	}
}

func TestFormalVerifyScriptRejectsTamperedObligations(t *testing.T) {
	t.Parallel()
	if _, err := exec.LookPath("z3"); err != nil {
		t.Skip("z3 not installed in PATH")
	}
	root := findRepoRoot(t)
	script := filepath.Join(root, "scripts", "verify-formal")
	tmp := t.TempDir()

	writeCase := func(name, inv, spec string) (string, string) {
		invPath := filepath.Join(tmp, name+".tsv")
		specPath := filepath.Join(tmp, name+".smt2")
		if err := os.WriteFile(invPath, []byte(inv), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(specPath, []byte(spec), 0o600); err != nil {
			t.Fatal(err)
		}
		return invPath, specPath
	}

	header := "id\tkind\texpected\towner_source\towner_test\n"
	cases := []struct {
		name    string
		inv     string
		spec    string
		wantErr string
	}{
		{
			name:    "deleted_obligation",
			inv:     header + "p1\tproperty\tunsat\ta.go\ta_test.go\np2\tproperty\tunsat\ta.go\ta_test.go\n",
			spec:    "(echo \"OBLIGATION:p1\")\n(assert false)\n(check-sat)\n",
			wantErr: "does not match obligation inventory",
		},
		{
			name:    "property_returns_sat",
			inv:     header + "p1\tproperty\tunsat\ta.go\ta_test.go\n",
			spec:    "(echo \"OBLIGATION:p1\")\n(assert true)\n(check-sat)\n",
			wantErr: "expected 'unsat', got 'sat'",
		},
		{
			name:    "context_returns_unsat",
			inv:     header + "c1\tcontext\tsat\ta.go\ta_test.go\n",
			spec:    "(echo \"OBLIGATION:c1\")\n(assert false)\n(check-sat)\n",
			wantErr: "expected 'sat', got 'unsat'",
		},
		{
			name:    "marker_mismatch",
			inv:     header + "p1\tproperty\tunsat\ta.go\ta_test.go\n",
			spec:    "(echo \"OBLIGATION:wrong\")\n(assert false)\n(check-sat)\n",
			wantErr: "obligation marker mismatch",
		},
		{
			name:    "solver_unknown",
			inv:     header + "p1\tproperty\tunsat\ta.go\ta_test.go\n",
			spec:    "(set-option :rlimit 1)\n(declare-const a (_ BitVec 64))\n(declare-const b (_ BitVec 64))\n(assert (= (bvmul a b) #x0000000000000011))\n(echo \"OBLIGATION:p1\")\n(check-sat)\n",
			wantErr: "expected 'unsat', got 'unknown'",
		},
		{
			name:    "z3_error",
			inv:     header + "p1\tproperty\tunsat\ta.go\ta_test.go\n",
			spec:    "(echo \"OBLIGATION:p1\")\n(assert\n(check-sat)\n",
			wantErr: "z3 exited with status",
		},
		{
			name:    "extra_output",
			inv:     header + "p1\tproperty\tunsat\ta.go\ta_test.go\n",
			spec:    "(echo \"OBLIGATION:p1\")\n(assert false)\n(check-sat)\n(echo \"extra\")\n",
			wantErr: "unexpected extra Z3 output",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			invPath, specPath := writeCase(tc.name, tc.inv, tc.spec)
			cmd := exec.CommandContext(t.Context(), script)
			cmd.Env = append(os.Environ(), "LATIS_FORMAL_INVENTORY="+invPath, "LATIS_FORMAL_SPEC="+specPath)
			out, err := cmd.CombinedOutput()
			if err == nil {
				t.Fatalf("expected verify-formal to fail for %s, got PASS:\n%s", tc.name, string(out))
			}
			if !strings.Contains(string(out), tc.wantErr) {
				t.Fatalf("verify-formal error for %s missing %q:\n%s", tc.name, tc.wantErr, string(out))
			}
		})
	}
}
