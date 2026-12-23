package scripts_test

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestMutationRequiresFailedTest(t *testing.T) {
	// Exercise four real catalog entries in a tiny module. The other targets
	// are absent, so inspect each verdict as well as the overall exit code.
	root := t.TempDir()
	script, readErr := os.ReadFile("mutate")
	if readErr != nil {
		t.Fatal(readErr)
	}
	for name, body := range map[string]string{
		"scripts/mutate": string(script),
		"go.mod":         "module fixture\n\ngo 1.27.5\n",
		"internal/policy/policy.go": `package policy
import "os"
func Allowed(bits int) bool {
	p := struct{ MinRSABits int; AllowClassicalStopgap bool }{3072, true}
	if !p.AllowClassicalStopgap { os.Exit(2) }
	if bits < p.MinRSABits { return false }
	return true
}
`,
		"internal/policy/audit_state.go": `package policy
import "io/fs"
func clean(dirInfo fs.FileInfo) bool {
	if !dirInfo.IsDir() { return false }
	rec := struct{ AssetCount int }{}
	return rec.AssetCount == 0 && true
}
`,
		"internal/policy/policy_test.go": `package policy_test
import (
	"testing"
	"fixture/internal/policy"
)
func TestBoundary(t *testing.T) {
	if !policy.Allowed(3072) { t.Fatal("boundary rejected") }
}
`,
	} {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	cmd := exec.CommandContext(t.Context(), "bash", "scripts/mutate")
	cmd.Dir = root
	cmd.Env = append(cmd.Environ(), "GOWORK=off", "GOPROXY=off", "GOFLAGS=-json -test.v=test2json")
	out, err := cmd.CombinedOutput()
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitCode() != 1 {
		t.Fatalf("expected mutation gate to fail, got %v\n%s", err, out)
	}
	report := strings.Join(strings.Fields(string(out)), " ")
	for _, want := range []string{
		"[KILLED] policy-rsa-min-bits-boundary internal/policy/policy.go caught by TestBoundary",
		"[ERROR] policy-rsa-stopgap-invert internal/policy/policy.go test command failed",
		"[SURVIVED] policy-audit-state-symlink-dir-guard",
		"[ERROR] policy-audit-state-asset-skip-guard internal/policy/audit_state.go compile failed",
		"Mutation score: 1/",
	} {
		if !strings.Contains(report, want) {
			t.Errorf("missing %q in report\n%s", want, out)
		}
	}
}
