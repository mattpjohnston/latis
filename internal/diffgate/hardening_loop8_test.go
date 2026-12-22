package diffgate_test

import (
	"strings"
	"testing"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

func TestDiffGateHardeningLoop8(t *testing.T) {
	t.Parallel()
	polPQC := policyWithPack(t, model.PackPQC)
	polAll := policyWithPack(t, model.PackAll)

	const sshdParentWithDropIn = `Include sshd_config.d/*.conf
Port 22
KexAlgorithms mlkem768x25519-sha256
PubkeyAcceptedAlgorithms ecdsa-sha2-nistp384
`

	const sshdBadDropIn = `HostKeyAlgorithms ssh-rsa
`

	const sshdParentWithOverrideAndBadDropIn = `Include sshd_config.d/*.conf
Port 22
KexAlgorithms mlkem768x25519-sha256
HostKeyAlgorithms ssh-rsa
PubkeyAcceptedAlgorithms ecdsa-sha2-nistp384
`

	const sshdOverrideDropIn = `HostKeyAlgorithms ecdsa-sha2-nistp384
`

	const sshdBadPubkeyDropIn = `PubkeyAcceptedAlgorithms ssh-rsa
`

	const sshdNoopDropIn = `Port 22
`

	t.Run("nit7_pure_directory_rename_sshd_with_preexisting_dropin_finding_passes", func(t *testing.T) {
		r := newGitTestRepo(t)
		r.write("sshA/sshd_config", sshdParentWithDropIn)
		r.write("sshA/sshd_config.d/00-bad.conf", sshdBadDropIn)
		r.commitAll("base sshA/sshd_config including sshd_config.d/00-bad.conf with pre-existing LATIS-SSH-002")

		// Pure unmodified directory rename: git mv sshA sshD must PASS (regs=0).
		r.branch("pr-pure-dir-mv-sshd")
		r.git("mv", "sshA", "sshD")
		r.commitAll("pure unmodified git mv sshA sshD")

		diffStatus := r.gitOutput("diff", "--name-status", "-M", "main..pr-pure-dir-mv-sshd")
		if !strings.Contains(diffStatus, "R100\tsshA/sshd_config\tsshD/sshd_config") ||
			!strings.Contains(diffStatus, "R100\tsshA/sshd_config.d/00-bad.conf\tsshD/sshd_config.d/00-bad.conf") {
			t.Fatalf("expected R100 rename detection for both sshd_config and drop-in, got:\n%s", diffStatus)
		}

		for _, pol := range []policy.Policy{polPQC, polAll} {
			res := evalAndValidate(t, r.dir, "main..pr-pure-dir-mv-sshd", pol)
			if res.GateStatus != model.GatePass || len(res.Regressions) != 0 {
				t.Fatalf("pack=%s: pure unmodified git mv sshA -> sshD with pre-existing drop-in finding must PASS, got %+v", pol.Pack, res)
			}
		}

		// Negative control 1: git mv sshA sshD + adding a new finding in the renamed drop-in MUST FAIL.
		r.branch("pr-dir-mv-add-dropin-finding")
		r.git("mv", "sshA", "sshD")
		r.write("sshD/sshd_config.d/00-bad.conf", sshdBadDropIn+"PubkeyAcceptedAlgorithms ssh-rsa\n")
		r.commitAll("rename sshA -> sshD and add new weak PubkeyAcceptedAlgorithms to drop-in")

		for _, pol := range []policy.Policy{polPQC, polAll} {
			res := evalAndValidate(t, r.dir, "main..pr-dir-mv-add-dropin-finding", pol)
			if res.GateStatus != model.GateFail || countRegRule(res.Regressions, policy.RuleGateNewClassical) == 0 {
				t.Fatalf("pack=%s: adding a new finding to co-renamed drop-in must FAIL with LATIS-GATE-003, got %+v", pol.Pack, res)
			}
			foundPubkeyReg := false
			for _, reg := range res.Regressions {
				if reg.RuleID == policy.RuleGateNewClassical && strings.Contains(reg.Message, "PubkeyAcceptedAlgorithms") {
					foundPubkeyReg = true
					break
				}
			}
			if !foundPubkeyReg {
				t.Fatalf("pack=%s: expected LATIS-GATE-003 for newly added PubkeyAcceptedAlgorithms, got %+v", pol.Pack, res.Regressions)
			}
		}

		// Negative control 2: git mv sshA sshD + adding a new finding in the parent sshd_config MUST FAIL.
		r.branch("pr-dir-mv-add-parent-finding")
		r.git("mv", "sshA", "sshD")
		r.write("sshD/sshd_config", sshdParentWithDropIn+"Match User legacy\n  PubkeyAcceptedAlgorithms ssh-rsa\n")
		r.commitAll("rename sshA -> sshD and add new Match finding in parent sshd_config")

		for _, pol := range []policy.Policy{polPQC, polAll} {
			res := evalAndValidate(t, r.dir, "main..pr-dir-mv-add-parent-finding", pol)
			if res.GateStatus != model.GateFail || countRegRule(res.Regressions, policy.RuleGateNewClassical) != 1 {
				t.Fatalf("pack=%s: adding a new Match finding in renamed parent sshd_config must FAIL with 1 LATIS-GATE-003, got %+v", pol.Pack, res)
			}
			if !strings.Contains(res.Regressions[0].Message, "PubkeyAcceptedAlgorithms") {
				t.Fatalf("pack=%s: expected LATIS-GATE-003 for newly added PubkeyAcceptedAlgorithms, got %+v", pol.Pack, res.Regressions[0])
			}
		}
	})

	t.Run("nit7_dir_rename_dropping_override_still_fails_while_preserving_b20", func(t *testing.T) {
		r := newGitTestRepo(t)
		r.write("sshA/sshd_config", sshdParentWithOverrideAndBadDropIn)
		r.write("sshA/sshd_config.d/00-override.conf", sshdOverrideDropIn)
		r.write("sshA/sshd_config.d/01-bad.conf", sshdBadPubkeyDropIn)
		r.write("sshB/sshd_config.d/00-noop.conf", sshdNoopDropIn)
		r.commitAll("base sshA with 00-override.conf and pre-existing finding in 01-bad.conf")

		// Control: pure directory rename preserving both 00-override.conf and 01-bad.conf MUST PASS.
		r.branch("pr-dir-mv-preserve-override-and-bad-dropin")
		r.git("mv", "sshA", "sshD")
		r.commitAll("pure unmodified git mv sshA sshD preserving override and bad drop-in")

		for _, pol := range []policy.Policy{polPQC, polAll} {
			res := evalAndValidate(t, r.dir, "main..pr-dir-mv-preserve-override-and-bad-dropin", pol)
			if res.GateStatus != model.GatePass || len(res.Regressions) != 0 {
				t.Fatalf("pack=%s: pure git mv sshA -> sshD preserving override + pre-existing 01-bad.conf must PASS, got %+v", pol.Pack, res)
			}
		}

		// Exploit 1: git mv sshA sshD + deleting 00-override.conf (exposing parent HostKeyAlgorithms ssh-rsa) MUST FAIL.
		r.branch("pr-dir-mv-drop-override-file")
		r.git("mv", "sshA", "sshD")
		r.git("rm", "-f", "sshD/sshd_config.d/00-override.conf")
		r.commitAll("rename sshA -> sshD while deleting 00-override.conf")

		for _, pol := range []policy.Policy{polPQC, polAll} {
			res := evalAndValidate(t, r.dir, "main..pr-dir-mv-drop-override-file", pol)
			if res.GateStatus != model.GateFail || len(res.Regressions) != 1 || countRegRule(res.Regressions, policy.RuleGateNewClassical) != 1 {
				t.Fatalf("pack=%s: deleting 00-override.conf during directory rename must FAIL with 1 LATIS-GATE-003, got %+v", pol.Pack, res)
			}
			reg := res.Regressions[0]
			if reg.File != "sshD/sshd_config" || reg.Line != 4 || !strings.Contains(reg.Message, "HostKeyAlgorithms") {
				t.Fatalf("pack=%s: expected LATIS-GATE-003 on sshD/sshd_config:4 for HostKeyAlgorithms, got %+v", pol.Pack, reg)
			}
		}

		// Exploit 2: git mv sshA sshD + replacing 00-override.conf with a noop (exposing parent HostKeyAlgorithms ssh-rsa) MUST FAIL.
		r.branch("pr-dir-mv-weaken-override-file")
		r.git("mv", "sshA", "sshD")
		r.write("sshD/sshd_config.d/00-override.conf", sshdNoopDropIn)
		r.commitAll("rename sshA -> sshD while stripping HostKeyAlgorithms override")

		for _, pol := range []policy.Policy{polPQC, polAll} {
			res := evalAndValidate(t, r.dir, "main..pr-dir-mv-weaken-override-file", pol)
			if res.GateStatus != model.GateFail || len(res.Regressions) != 1 || countRegRule(res.Regressions, policy.RuleGateNewClassical) != 1 {
				t.Fatalf("pack=%s: weakening 00-override.conf during directory rename must FAIL with 1 LATIS-GATE-003, got %+v", pol.Pack, res)
			}
			reg := res.Regressions[0]
			if reg.File != "sshD/sshd_config" || reg.Line != 4 || !strings.Contains(reg.Message, "HostKeyAlgorithms") {
				t.Fatalf("pack=%s: expected LATIS-GATE-003 on sshD/sshd_config:4 for HostKeyAlgorithms, got %+v", pol.Pack, reg)
			}
		}

		// Exploit 3 (Blocking #20): moving only sshA/sshd_config -> sshB/sshd_config (without drop-ins) MUST FAIL.
		r.branch("pr-mv-only-parent-losing-override")
		r.git("mv", "sshA/sshd_config", "sshB/sshd_config")
		r.commitAll("move only sshA/sshd_config to sshB/sshd_config losing override")

		for _, pol := range []policy.Policy{polPQC, polAll} {
			res := evalAndValidate(t, r.dir, "main..pr-mv-only-parent-losing-override", pol)
			if res.GateStatus != model.GateFail || len(res.Regressions) != 1 || countRegRule(res.Regressions, policy.RuleGateNewClassical) != 1 {
				t.Fatalf("pack=%s: moving only parent sshd_config to sshB/ must FAIL with 1 LATIS-GATE-003, got %+v", pol.Pack, res)
			}
			reg := res.Regressions[0]
			if reg.File != "sshB/sshd_config" || reg.Line != 4 || !strings.Contains(reg.Message, "HostKeyAlgorithms") {
				t.Fatalf("pack=%s: expected LATIS-GATE-003 on sshB/sshd_config:4 for HostKeyAlgorithms, got %+v", pol.Pack, reg)
			}
		}
	})
}
