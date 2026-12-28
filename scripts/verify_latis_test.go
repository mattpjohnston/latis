package scripts_test

import (
	"os/exec"
	"testing"
)

func TestVerifyLatisJSONHelpers(t *testing.T) {
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Fatalf("python3 is required to run verify-latis helper unit tests: %v", err)
	}
	cmd := exec.CommandContext(t.Context(), py, "-B", "-m", "unittest", "-v", "test_verify_latis")
	cmd.Dir = "../.agents/skills/verify-latis/scripts"
	cmd.Env = append(cmd.Environ(), "PYTHONDONTWRITEBYTECODE=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("verify-latis helper unit tests failed: %v\n%s", err, out)
	}
}
