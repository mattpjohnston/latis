package diffgate_test

import (
	"os/exec"
	"strings"
	"testing"

	"github.com/mattpjohnston/latis/internal/diffgate"
	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

func TestDiffGateAcceptsTreeOnlyEndpoints(t *testing.T) {
	t.Parallel()
	r := newGitTestRepo(t)
	r.write("nginx/pqc.conf", "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n")
	r.commitAll("base")
	r.write("nginx/pqc.conf", "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519;\n}\n")
	r.commitAll("drop hybrid KEX")

	revParse := func(ref string) string {
		t.Helper()
		out, err := exec.CommandContext(t.Context(), "git", "-C", r.dir, "rev-parse", "--verify", ref).Output()
		if err != nil {
			t.Fatalf("rev-parse %s: %v", ref, err)
		}
		return strings.TrimSpace(string(out))
	}
	baseCommit, headCommit := revParse("HEAD~1"), revParse("HEAD")
	baseTree, headTree := revParse("HEAD~1^{tree}"), revParse("HEAD^{tree}")

	for _, tc := range []struct {
		name, base, head, wantBaseSHA, wantHeadSHA string
	}{
		{"both_trees", baseTree, headTree, "", ""},
		{"tree_base", baseTree, headCommit, "", headCommit},
		{"tree_head", baseCommit, headTree, baseCommit, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			res, err := diffgate.EvaluateRange(t.Context(), r.dir, tc.base+".."+tc.head, policyWithPack(t, model.PackPQC))
			if err != nil {
				t.Fatalf("EvaluateRange: %v", err)
			}
			if invErr := res.ValidateInvariants(); invErr != nil {
				t.Fatalf("ValidateInvariants: %v", invErr)
			}
			// A tree has no commit identity, so its SHA must stay empty rather than pose as a commit.
			if res.BaseSHA != tc.wantBaseSHA || res.HeadSHA != tc.wantHeadSHA {
				t.Fatalf("BaseSHA=%q HeadSHA=%q, want %q and %q", res.BaseSHA, res.HeadSHA, tc.wantBaseSHA, tc.wantHeadSHA)
			}
			if res.GateStatus != model.GateFail || len(res.Regressions) != 1 || res.Regressions[0].RuleID != policy.RuleGateTLSDowngrade {
				t.Fatalf("expected one TLS downgrade regression, got status=%s regressions=%+v", res.GateStatus, res.Regressions)
			}
			if gotID := res.Regressions[0].OccurrenceID; (gotID != "") != (tc.wantHeadSHA != "") {
				t.Fatalf("OccurrenceID = %q with head commit %q; it must exist only when bound to a commit", gotID, tc.wantHeadSHA)
			}
		})
	}
}
