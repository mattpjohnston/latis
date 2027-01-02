package diffgate_test

import (
	"testing"

	"github.com/mattpjohnston/latis/internal/model"
)

func TestDiffGateGoMaxVersionAndGODEBUGRegressions(t *testing.T) {
	t.Parallel()
	pol := policyWithPack(t, model.PackPQC)

	t.Run("adding_max_version_tls12_fails", func(t *testing.T) {
		t.Parallel()
		r := newGitTestRepo(t)
		r.write("srv.go", "package srv\n\nimport \"crypto/tls\"\n\nfunc cfg() *tls.Config {\n\treturn &tls.Config{}\n}\n")
		r.commitAll("base")

		r.branch("pr-maxver")
		r.write("srv.go", "package srv\n\nimport \"crypto/tls\"\n\nfunc cfg() *tls.Config {\n\treturn &tls.Config{MaxVersion: tls.VersionTLS12}\n}\n")
		r.commitAll("cap MaxVersion to TLS 1.2")

		res := evalAndValidate(t, r.dir, "main..pr-maxver", pol)
		if res.GateStatus != model.GateFail || len(res.Regressions) == 0 {
			t.Fatalf("expected GateFail when adding MaxVersion: tls.VersionTLS12, got status=%s regs=%+v", res.GateStatus, res.Regressions)
		}
	})

	t.Run("adding_setenv_godebug_tlsmlkem0_fails", func(t *testing.T) {
		t.Parallel()
		r := newGitTestRepo(t)
		r.write("main.go", "package main\n\nfunc main() {}\n")
		r.commitAll("base")

		r.branch("pr-godebug")
		r.write("main.go", "package main\n\nimport \"os\"\n\nfunc main() {\n\t_ = os.Setenv(\"GODEBUG\", \"tlsmlkem=0\")\n}\n")
		r.commitAll("disable ML-KEM via os.Setenv")

		res := evalAndValidate(t, r.dir, "main..pr-godebug", pol)
		if res.GateStatus != model.GateFail || len(res.Regressions) == 0 {
			t.Fatalf("expected GateFail when adding os.Setenv GODEBUG tlsmlkem=0, got status=%s regs=%+v", res.GateStatus, res.Regressions)
		}
	})
}
