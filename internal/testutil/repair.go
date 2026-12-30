package testutil

import (
	"encoding/json"
	"strings"
	"testing"
)

// CheckRepair checks the public JSON contract shared by proof reports and gate findings.
// An empty triage requires all four fields to be absent, even as nulls.
func CheckRepair(t testing.TB, report any, triage string, rerun ...string) {
	t.Helper()
	data, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]any
	if err := json.Unmarshal(data, &fields); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"fix", "verify", "breaks", "triage"} {
		v, present := fields[key]
		s, ok := v.(string)
		if triage == "" && present || triage != "" && (!ok || strings.TrimSpace(s) == "") {
			t.Fatalf("unexpected %s=%v for triage %q", key, v, triage)
		}
		if strings.Contains(strings.ToLower(s), "strengthen the invariant") || s == "inductive_strengthening_needed" {
			t.Fatalf("unsupported induction advice in %s: %s", key, s)
		}
	}
	if triage == "" {
		return
	}
	cmd, _ := fields["verify"].(string)
	if fields["triage"] != triage || !strings.HasPrefix(cmd, "latis ") {
		t.Fatalf("want %s and a rerun command, got %v, %q", triage, fields["triage"], cmd)
	}
	for _, part := range rerun {
		if !strings.Contains(cmd, part) {
			t.Errorf("verify %q missing %q", cmd, part)
		}
	}
}
