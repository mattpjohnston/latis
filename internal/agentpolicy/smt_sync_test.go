package agentpolicy_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mattpjohnston/latis/internal/agentpolicy"
)

func TestProof8cSMTSync(t *testing.T) {
	t.Parallel()

	dir, err := os.Getwd()
	if err != nil {
		t.Fatalf("os.Getwd: %v", err)
	}
	for {
		if _, statErr := os.Stat(filepath.Join(dir, "go.mod")); statErr == nil {
			break
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("could not locate go.mod walking up from working directory")
		}
		dir = parent
	}

	specPath := filepath.Join(dir, "formal", "policy_invariants.smt2")
	raw, err := os.ReadFile(specPath)
	if err != nil {
		t.Fatalf("read %s: %v", specPath, err)
	}
	content := string(raw)

	const (
		beginMarker = "; BEGIN GENERATED: proof_8c\n"
		endMarker   = "; END GENERATED: proof_8c\n"
	)

	if gotBegin := strings.Count(content, beginMarker); gotBegin != 1 {
		t.Fatalf("%s: expected 1 %q marker, got %d", specPath, strings.TrimSpace(beginMarker), gotBegin)
	}
	if gotEnd := strings.Count(content, endMarker); gotEnd != 1 {
		t.Fatalf("%s: expected 1 %q marker, got %d", specPath, strings.TrimSpace(endMarker), gotEnd)
	}

	start := strings.Index(content, beginMarker)
	relEnd := strings.Index(content[start:], endMarker)
	if relEnd < 0 {
		t.Fatalf("%s: %q appears before %q", specPath, strings.TrimSpace(endMarker), strings.TrimSpace(beginMarker))
	}

	got := content[start : start+relEnd+len(endMarker)]
	want := agentpolicy.EmitProof8cSMTLIB()
	if got != want {
		t.Fatalf("formal/policy_invariants.smt2 Proof 8c block is out of sync with agentpolicy.EmitProof8cSMTLIB()\n--- got (%d bytes) ---\n%s\n--- want (%d bytes) ---\n%s", len(got), got, len(want), want)
	}
}

func TestSMTSync(t *testing.T) {
	t.Run("proof_8c", TestProof8cSMTSync)
}
