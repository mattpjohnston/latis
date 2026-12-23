package diffgate_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

func TestDiffGateHardeningLoop7(t *testing.T) {
	t.Parallel()
	polPQC := policyWithPack(t, model.PackPQC)
	polHard := policyWithPack(t, model.PackHardening)
	polAll := policyWithPack(t, model.PackAll)

	const sshdWithOverride = `Include sshd_config.d/*.conf
Port 22
KexAlgorithms mlkem768x25519-sha256
HostKeyAlgorithms ssh-rsa
PubkeyAcceptedAlgorithms ssh-rsa
`

	const sshdOverrideHostKey = `HostKeyAlgorithms ecdsa-sha2-nistp384
`

	const sshdNoopDropIn = `Port 22
`

	t.Run("b20_non_tf_sshd_rename_does_not_smuggle_newly_exposed_hostkey_past_gate003", func(t *testing.T) {
		r := newGitTestRepo(t)
		r.write("sshA/sshd_config", sshdWithOverride)
		r.write("sshA/sshd_config.d/00-override.conf", sshdOverrideHostKey)
		// sshB has a valid drop-in directory that does not override HostKeyAlgorithms,
		// so Include sshd_config.d/*.conf still resolves cleanly after git mv (preserving
		// HasMLKEMKEX = true and isolating the LATIS-GATE-003 check on HostKeyAlgorithms).
		r.write("sshB/sshd_config.d/00-noop.conf", sshdNoopDropIn)
		r.commitAll("base sshA/sshd_config with drop-in overriding HostKeyAlgorithms")

		// Exploit PR: git mv sshA/sshd_config sshB/sshd_config, losing sshA's override
		// on line 4 HostKeyAlgorithms ssh-rsa (same RuleID LATIS-SSH-002 as pre-existing
		// line 5 PubkeyAcceptedAlgorithms ssh-rsa).
		r.branch("pr-mv-sshd-lose-override")
		r.git("mv", "sshA/sshd_config", "sshB/sshd_config")
		r.commitAll("move sshA/sshd_config to sshB/sshd_config losing HostKeyAlgorithms override")

		if diffStatus := r.gitOutput("diff", "--name-status", "-M", "main..pr-mv-sshd-lose-override"); !strings.Contains(diffStatus, "R100\tsshA/sshd_config\tsshB/sshd_config") {
			t.Fatalf("expected R100 rename detection for sshd_config, got:\n%s", diffStatus)
		}

		for _, pol := range []policy.Policy{polPQC, polAll} {
			res := evalAndValidate(t, r.dir, "main..pr-mv-sshd-lose-override", pol)
			if res.GateStatus != model.GateFail || len(res.Regressions) != 1 || countRegRule(res.Regressions, policy.RuleGateNewClassical) != 1 {
				t.Fatalf("pack=%s: expected GateFail with exactly 1 LATIS-GATE-003 for newly exposed HostKeyAlgorithms, got %+v", pol.Pack, res)
			}
			reg := res.Regressions[0]
			if reg.RuleID != policy.RuleGateNewClassical || reg.File != "sshB/sshd_config" || reg.Line != 4 || !strings.Contains(reg.Message, "HostKeyAlgorithms") {
				t.Fatalf("pack=%s: expected LATIS-GATE-003 on sshB/sshd_config:4 for HostKeyAlgorithms, got %+v", pol.Pack, reg)
			}
			if strings.Contains(reg.Message, "PubkeyAcceptedAlgorithms") {
				t.Fatalf("pack=%s: pre-existing PubkeyAcceptedAlgorithms finding must not be reported as new regression: %+v", pol.Pack, reg)
			}
		}

		// Variant where sshB/sshd_config.d/00-noop.conf did NOT exist in baseTree (added in the PR),
		// so basePForFPs falls back to raw scanSSHConfig while headP resolves sshB's drop-in.
		r.branch("pr-mv-sshd-new-dir-noop-dropin")
		if err := os.MkdirAll(filepath.Join(r.dir, "sshC"), 0o750); err != nil {
			t.Fatal(err)
		}
		r.git("mv", "sshA/sshd_config", "sshC/sshd_config")
		r.write("sshC/sshd_config.d/00-noop.conf", sshdNoopDropIn)
		r.commitAll("move sshA/sshd_config to new sshC/ with non-overriding drop-in")

		for _, pol := range []policy.Policy{polPQC, polAll} {
			res := evalAndValidate(t, r.dir, "main..pr-mv-sshd-new-dir-noop-dropin", pol)
			if res.GateStatus != model.GateFail || len(res.Regressions) != 1 || countRegRule(res.Regressions, policy.RuleGateNewClassical) != 1 {
				t.Fatalf("pack=%s: expected GateFail with exactly 1 LATIS-GATE-003 in new sshC/, got %+v", pol.Pack, res)
			}
			reg := res.Regressions[0]
			if reg.RuleID != policy.RuleGateNewClassical || reg.File != "sshC/sshd_config" || reg.Line != 4 || !strings.Contains(reg.Message, "HostKeyAlgorithms") {
				t.Fatalf("pack=%s: expected LATIS-GATE-003 on sshC/sshd_config:4 for HostKeyAlgorithms, got %+v", pol.Pack, reg)
			}
		}

		// Control PR: pure unmodified git mv of the entire sshA directory (preserving the
		// drop-in override so no new findings are exposed) must PASS.
		r.branch("pr-mv-sshd-with-override")
		r.git("mv", "sshA", "sshD")
		r.commitAll("pure unmodified git mv sshA sshD preserving override")

		for _, pol := range []policy.Policy{polPQC, polAll} {
			res := evalAndValidate(t, r.dir, "main..pr-mv-sshd-with-override", pol)
			if res.GateStatus != model.GatePass || len(res.Regressions) != 0 {
				t.Fatalf("pack=%s: pure unmodified git mv sshA -> sshD preserving override must PASS, got %+v", pol.Pack, res)
			}
		}
	})

	t.Run("b20_pure_unmodified_git_mv_sshd_with_preexisting_findings_passes", func(t *testing.T) {
		r := newGitTestRepo(t)
		const standaloneWeakSSHD = `Port 22
KexAlgorithms mlkem768x25519-sha256
PubkeyAcceptedAlgorithms ssh-rsa
`
		const rootOmittedPubkeySSHD = `Port 22
KexAlgorithms mlkem768x25519-sha256
HostKeyAlgorithms ecdsa-sha2-nistp384
`
		r.write("sshA/sshd_config", standaloneWeakSSHD)
		r.write("sshd_config", rootOmittedPubkeySSHD)
		r.commitAll("base standalone sshd_config files with pre-existing findings")

		r.branch("pr-pure-mv-sshd")
		if err := os.MkdirAll(filepath.Join(r.dir, "sshB"), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(r.dir, "etc", "ssh"), 0o750); err != nil {
			t.Fatal(err)
		}
		r.git("mv", "sshA/sshd_config", "sshB/sshd_config")
		r.git("mv", "sshd_config", "etc/ssh/sshd_config")
		r.commitAll("pure unmodified git mv of sshd_config files")

		for _, pol := range []policy.Policy{polPQC, polAll} {
			res := evalAndValidate(t, r.dir, "main..pr-pure-mv-sshd", pol)
			if res.GateStatus != model.GatePass || len(res.Regressions) != 0 {
				t.Fatalf("pack=%s: pure unmodified git mv of sshd_config with pre-existing findings must PASS, got %+v", pol.Pack, res)
			}
		}
	})

	t.Run("b20_renamed_sshd_does_not_collide_dropin_finding_with_parent_line", func(t *testing.T) {
		r := newGitTestRepo(t)
		// Line 3 of sshA/sshd_config is shadowed by line 3 of sshA/sshd_config.d/00-bad.conf,
		// which emits the exact same RuleID, Line, Subkind, and Message on a different file path.
		const parentSSHD = `Include sshd_config.d/*.conf
KexAlgorithms mlkem768x25519-sha256
HostKeyAlgorithms ssh-rsa
PubkeyAcceptedAlgorithms ecdsa-sha2-nistp384
`
		const dropInSameLine = `# line 1
# line 2
HostKeyAlgorithms ssh-rsa
`
		r.write("sshA/sshd_config", parentSSHD)
		r.write("sshA/sshd_config.d/00-bad.conf", dropInSameLine)
		r.write("sshB/sshd_config.d/00-noop.conf", sshdNoopDropIn)
		r.commitAll("base sshA/sshd_config shadowed by drop-in finding on same line number")

		r.branch("pr-mv-sshd-dropin-collision")
		r.git("mv", "sshA/sshd_config", "sshB/sshd_config")
		r.commitAll("move sshA/sshd_config to sshB/sshd_config exposing parent line 3")

		for _, pol := range []policy.Policy{polPQC, polAll} {
			res := evalAndValidate(t, r.dir, "main..pr-mv-sshd-dropin-collision", pol)
			if res.GateStatus != model.GateFail || len(res.Regressions) != 1 || countRegRule(res.Regressions, policy.RuleGateNewClassical) != 1 {
				t.Fatalf("pack=%s: expected GateFail with exactly 1 LATIS-GATE-003 when drop-in finding is on a different file, got %+v", pol.Pack, res)
			}
			reg := res.Regressions[0]
			if reg.RuleID != policy.RuleGateNewClassical || reg.File != "sshB/sshd_config" || reg.Line != 3 || !strings.Contains(reg.Message, "HostKeyAlgorithms") {
				t.Fatalf("pack=%s: expected LATIS-GATE-003 on sshB/sshd_config:3 for HostKeyAlgorithms, got %+v", pol.Pack, reg)
			}
		}
	})

	t.Run("b20_renamed_file_with_preexisting_exempt_and_new_same_rule_finding_fails", func(t *testing.T) {
		r := newGitTestRepo(t)
		const baseExemptNginx = `http {
  limit_req_zone $binary_remote_addr zone=api:10m rate=10r/s;
  server {
    listen 8080; # latis-exempt: pre-existing legacy listener
    server_name legacy.example.com;
    location /legacy {
      proxy_pass http://legacy_backend;
    }
  }
  server {
    listen 443 ssl;
    server_name api.example.com;
    ssl_protocols TLSv1.3;
    ssl_ecdh_curve X25519MLKEM768;
    location /api {
      limit_req zone=api burst=20 nodelay;
      proxy_pass http://api_backend;
    }
  }
}
`
		const baseExemptSSHD = `Include sshd_config.d/*.conf
Port 22
PermitRootLogin no
PasswordAuthentication no
KexAlgorithms mlkem768x25519-sha256
HostKeyAlgorithms ssh-rsa
PubkeyAcceptedAlgorithms ssh-rsa # latis-exempt: pre-existing legacy clients
`
		r.write("nginx/old.conf", baseExemptNginx)
		r.write("sshA/sshd_config", baseExemptSSHD)
		r.write("sshA/sshd_config.d/00-override.conf", sshdOverrideHostKey)
		r.write("sshB/sshd_config.d/00-noop.conf", sshdNoopDropIn)
		r.commitAll("base configs with pre-existing exempted findings")

		// Control: pure unmodified git mv of nginx/old.conf with its pre-existing exempted
		// LATIS-HARD-001 finding must PASS.
		r.branch("pr-pure-mv-exempt-nginx")
		r.git("mv", "nginx/old.conf", "nginx/new.conf")
		r.commitAll("pure unmodified git mv of nginx with pre-existing exempted finding")

		for _, pol := range []policy.Policy{polHard, polAll} {
			res := evalAndValidate(t, r.dir, "main..pr-pure-mv-exempt-nginx", pol)
			if res.GateStatus != model.GatePass || len(res.Regressions) != 0 {
				t.Fatalf("pack=%s: pure unmodified git mv with pre-existing exempted finding must PASS, got %+v", pol.Pack, res)
			}
		}

		// Case 1 (Hardening): git mv nginx/old.conf -> nginx/new.conf + newly introduced
		// unexempted LATIS-HARD-001 server block on another line -> GateFail (LATIS-GATE-004).
		r.branch("pr-mv-exempt-nginx-add-active-same-rule")
		r.git("mv", "nginx/old.conf", "nginx/new.conf")
		r.write("nginx/new.conf", strings.TrimSuffix(baseExemptNginx, "}\n")+`  server {
    listen 8081;
    server_name new.example.com;
    location /new {
      proxy_pass http://new_backend;
    }
  }
}
`)
		r.commitAll("rename nginx/old.conf and add new unprotected server block")

		if diffStatus := r.gitOutput("diff", "--name-status", "-M", "main..pr-mv-exempt-nginx-add-active-same-rule"); !strings.HasPrefix(diffStatus, "R") {
			t.Fatalf("expected git rename detection for nginx/old.conf -> nginx/new.conf, got:\n%s", diffStatus)
		}

		for _, pol := range []policy.Policy{polHard, polAll} {
			res := evalAndValidate(t, r.dir, "main..pr-mv-exempt-nginx-add-active-same-rule", pol)
			if res.GateStatus != model.GateFail || len(res.Regressions) != 1 || countRegRule(res.Regressions, policy.RuleGateHardeningRegression) != 1 {
				t.Fatalf("pack=%s: expected GateFail with 1 LATIS-GATE-004 for newly introduced same-RuleID finding, got %+v", pol.Pack, res)
			}
			if res.Regressions[0].File != "nginx/new.conf" || !strings.Contains(res.Regressions[0].Message, "new.example.com") {
				t.Fatalf("pack=%s: expected regression for new.example.com in nginx/new.conf, got %+v", pol.Pack, res.Regressions[0])
			}
		}

		// Case 2 (Hardening): git mv nginx/old.conf -> nginx/new.conf + newly introduced
		// EXEMPTED LATIS-HARD-001 server block on another line -> GateFail (LATIS-GATE-004).
		r.branch("pr-mv-exempt-nginx-add-exempt-same-rule")
		r.git("mv", "nginx/old.conf", "nginx/new.conf")
		r.write("nginx/new.conf", strings.TrimSuffix(baseExemptNginx, "}\n")+`  server {
    listen 8082; # latis-exempt: unapproved inline exemption
    server_name sneaky.example.com;
    location /sneaky {
      proxy_pass http://sneaky_backend;
    }
  }
}
`)
		r.commitAll("rename nginx/old.conf and add new inline-exempted unprotected server block")

		if diffStatus := r.gitOutput("diff", "--name-status", "-M", "main..pr-mv-exempt-nginx-add-exempt-same-rule"); !strings.HasPrefix(diffStatus, "R") {
			t.Fatalf("expected git rename detection for nginx/old.conf -> nginx/new.conf, got:\n%s", diffStatus)
		}

		for _, pol := range []policy.Policy{polHard, polAll} {
			res := evalAndValidate(t, r.dir, "main..pr-mv-exempt-nginx-add-exempt-same-rule", pol)
			if res.GateStatus != model.GateFail || len(res.Regressions) != 1 || countRegRule(res.Regressions, policy.RuleGateHardeningRegression) != 1 {
				t.Fatalf("pack=%s: expected GateFail with 1 LATIS-GATE-004 for newly introduced exempted same-RuleID finding, got %+v", pol.Pack, res)
			}
			if res.Regressions[0].File != "nginx/new.conf" || !strings.Contains(res.Regressions[0].Message, "sneaky.example.com") {
				t.Fatalf("pack=%s: expected exemption regression for sneaky.example.com in nginx/new.conf, got %+v", pol.Pack, res.Regressions[0])
			}
		}

		// Case 3 (PQC): git mv sshA/sshd_config -> sshB/sshd_config with 1 pre-existing exempted
		// LATIS-SSH-002 finding (PubkeyAcceptedAlgorithms) + newly exposed unexempted LATIS-SSH-002
		// finding (HostKeyAlgorithms) on another line -> GateFail (LATIS-GATE-003).
		r.branch("pr-mv-exempt-sshd-expose-same-rule")
		r.git("mv", "sshA/sshd_config", "sshB/sshd_config")
		r.commitAll("rename sshd_config with pre-existing exempted finding exposing HostKeyAlgorithms")

		for _, pol := range []policy.Policy{polPQC, polAll} {
			res := evalAndValidate(t, r.dir, "main..pr-mv-exempt-sshd-expose-same-rule", pol)
			if res.GateStatus != model.GateFail || len(res.Regressions) != 1 || countRegRule(res.Regressions, policy.RuleGateNewClassical) != 1 {
				t.Fatalf("pack=%s: expected GateFail with exactly 1 LATIS-GATE-003 for newly exposed HostKeyAlgorithms alongside exempted PubkeyAcceptedAlgorithms, got %+v", pol.Pack, res)
			}
			reg := res.Regressions[0]
			if reg.RuleID != policy.RuleGateNewClassical || reg.File != "sshB/sshd_config" || reg.Line != 6 || !strings.Contains(reg.Message, "HostKeyAlgorithms") {
				t.Fatalf("pack=%s: expected LATIS-GATE-003 on sshB/sshd_config:6 for HostKeyAlgorithms, got %+v", pol.Pack, reg)
			}
		}
	})
}
