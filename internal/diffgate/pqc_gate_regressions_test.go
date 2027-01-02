package diffgate_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mattpjohnston/latis/internal/diffgate"
	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/testutil"
)

func TestDiffGatePQCInlineExemptionRejected(t *testing.T) {
	t.Parallel()
	pol := policyWithPack(t, model.PackPQC)

	t.Run("new_file_with_pqc_exempt_fails", func(t *testing.T) {
		t.Parallel()
		r := newGitTestRepo(t)
		r.write("README.md", "# base\n")
		r.commitAll("init")

		r.branch("pr-pqc-exempt")
		r.write("nginx.conf", "server {\n  listen 443 ssl;\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519; # pqc-exempt: trust me\n}\n")
		r.commitAll("add classical crypto with inline pqc-exempt")

		res := evalAndValidate(t, r.dir, "main..pr-pqc-exempt", pol)
		if res.GateStatus != model.GateFail || len(res.Regressions) != 1 {
			t.Fatalf("expected GateFail with 1 regression, got status=%s regs=%+v", res.GateStatus, res.Regressions)
		}
		reg := res.Regressions[0]
		if reg.RuleID != policy.RuleGateNewClassical || reg.SourceFingerprint == "" || !strings.Contains(reg.Message, "exemption") {
			t.Fatalf("expected LATIS-GATE-003 exemption regression with SourceFingerprint, got %+v", reg)
		}
	})

	t.Run("new_file_with_latis_exempt_fails", func(t *testing.T) {
		t.Parallel()
		r := newGitTestRepo(t)
		r.write("README.md", "# base\n")
		r.commitAll("init")

		r.branch("pr-latis-exempt")
		r.write("nginx.conf", "server {\n  listen 443 ssl;\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519; # latis-exempt: temporary\n}\n")
		r.commitAll("add classical crypto with inline latis-exempt")

		res := evalAndValidate(t, r.dir, "main..pr-latis-exempt", pol)
		if res.GateStatus != model.GateFail || len(res.Regressions) != 1 || res.Regressions[0].RuleID != policy.RuleGateNewClassical {
			t.Fatalf("expected GateFail with 1 LATIS-GATE-003 regression, got status=%s regs=%+v", res.GateStatus, res.Regressions)
		}
	})

	t.Run("adding_inline_exemption_to_existing_classical_fails", func(t *testing.T) {
		t.Parallel()
		r := newGitTestRepo(t)
		r.write("nginx.conf", "server {\n  listen 443 ssl;\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519;\n}\n")
		r.commitAll("base classical")

		r.branch("pr-silence")
		r.write("nginx.conf", "server {\n  listen 443 ssl;\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519; # pqc-exempt: silence existing\n}\n")
		r.commitAll("add inline exemption to existing finding")

		res := evalAndValidate(t, r.dir, "main..pr-silence", pol)
		if res.GateStatus != model.GateFail || len(res.Regressions) != 1 || res.Regressions[0].RuleID != policy.RuleGateNewClassical {
			t.Fatalf("expected GateFail for newly added PQC inline exemption, got status=%s regs=%+v", res.GateStatus, res.Regressions)
		}
	})

	t.Run("preexisting_base_inline_exemption_passes_but_second_fails", func(t *testing.T) {
		t.Parallel()
		r := newGitTestRepo(t)
		baseConf := "http {\n  server {\n    listen 443 ssl;\n    ssl_protocols TLSv1.3;\n    ssl_ecdh_curve X25519; # pqc-exempt: legacy middlebox\n  }\n}\n"
		r.write("nginx.conf", baseConf)
		r.commitAll("base with approved inline exemption")

		r.branch("pr-benign")
		r.write("nginx.conf", "# comment\n"+baseConf)
		r.commitAll("unrelated comment")
		passRes := evalAndValidate(t, r.dir, "main..pr-benign", pol)
		if passRes.GateStatus != model.GatePass || len(passRes.Regressions) != 0 {
			t.Fatalf("expected pre-existing base PQC inline exemption to pass, got status=%s regs=%+v", passRes.GateStatus, passRes.Regressions)
		}

		r.branch("pr-second-exempt")
		r.write("nginx.conf", "http {\n  server {\n    listen 8443 ssl;\n    ssl_protocols TLSv1.3;\n    ssl_ecdh_curve X25519; # pqc-exempt: inserted before existing\n  }\n  server {\n    listen 443 ssl;\n    ssl_protocols TLSv1.3;\n    ssl_ecdh_curve X25519; # pqc-exempt: legacy middlebox\n  }\n}\n")
		r.commitAll("insert second exempted block before existing one")
		failRes := evalAndValidate(t, r.dir, "main..pr-second-exempt", pol)
		if failRes.GateStatus != model.GateFail || len(failRes.Regressions) != 1 || failRes.Regressions[0].RuleID != policy.RuleGateNewClassical || failRes.Regressions[0].Line != 5 {
			t.Fatalf("expected second inline exemption attributed to inserted line 5, got status=%s regs=%+v", failRes.GateStatus, failRes.Regressions)
		}
	})

	t.Run("base_waiver_allows_without_inline_comment_but_not_with_inline_comment", func(t *testing.T) {
		t.Parallel()
		fixedNow := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
		evalAtFixedNow := func(repoDir, gitRange string) *model.DiffResult {
			t.Helper()
			res, err := diffgate.EvaluateRangeWithOptions(t.Context(), repoDir, gitRange, pol, model.DiffEvalOptions{Now: fixedNow})
			if err != nil {
				t.Fatalf("EvaluateRangeWithOptions(%s): %v", gitRange, err)
			}
			if err := res.ValidateInvariants(); err != nil {
				t.Fatalf("ValidateInvariants(%s): %v", gitRange, err)
			}
			return res
		}

		r := newGitTestRepo(t)
		r.write("README.md", "# base\n")
		r.commitAll("init")

		r.branch("pr-with-inline")
		r.write("nginx.conf", "server {\n  listen 443 ssl;\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519; # pqc-exempt: temporary\n}\n")
		r.commitAll("add inline exempt classical")

		resNoWaiver := evalAtFixedNow(r.dir, "main..pr-with-inline")
		if resNoWaiver.GateStatus != model.GateFail || len(resNoWaiver.Regressions) != 1 || resNoWaiver.Regressions[0].SourceFingerprint == "" {
			t.Fatalf("expected inline exemption regression with SourceFingerprint, got %+v", resNoWaiver)
		}
		srcFP := resNoWaiver.Regressions[0].SourceFingerprint

		r.git("checkout", "main")
		ledger := &policy.FeedbackLedger{Version: "1"}
		if err := ledger.Upsert(policy.FeedbackEntry{
			Fingerprint: srcFP,
			RuleID:      policy.RuleTLSKEX,
			File:        "nginx.conf",
			Status:      model.FeedbackFalsePos,
			ExpiresAt:   "2026-12-31",
			Reason:      "base-approved temporary exception",
		}); err != nil {
			t.Fatal(err)
		}
		if err := ledger.Save(r.dir); err != nil {
			t.Fatal(err)
		}
		r.commitAll("commit base waiver")

		resStillInline := evalAtFixedNow(r.dir, "main..pr-with-inline")
		if resStillInline.GateStatus != model.GateFail {
			t.Fatalf("expected base waiver NOT to suppress active inline PQC exemption, got %+v", resStillInline)
		}

		r.branch("pr-no-inline")
		r.write("nginx.conf", "server {\n  listen 443 ssl;\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519;\n}\n")
		r.commitAll("add waived classical without inline comment")

		resWaived := evalAtFixedNow(r.dir, "main..pr-no-inline")
		if resWaived.GateStatus != model.GatePass || len(resWaived.Regressions) != 0 {
			t.Fatalf("expected base-waived finding without inline comment to pass, got %+v", resWaived)
		}
	})
}

func TestDiffGatePQCDuplicateFingerprintDowngradeFails(t *testing.T) {
	t.Parallel()
	pol := policyWithPack(t, model.PackPQC)

	baseThreeBlockNginx := `http {
  server {
    listen 443 ssl;
    server_name legacy.example.invalid;
    ssl_protocols TLSv1.3;
    ssl_ecdh_curve X25519;
  }
  server {
    listen 8443 ssl;
    server_name api.example.invalid;
    ssl_protocols TLSv1.3;
    ssl_ecdh_curve X25519MLKEM768;
  }
  server {
    listen 9443 ssl;
    server_name admin.example.invalid;
    ssl_protocols TLSv1.3;
    ssl_ecdh_curve X25519MLKEM768;
  }
}
`
	downgradedThreeBlockNginx := `http {
  server {
    listen 443 ssl;
    server_name legacy.example.invalid;
    ssl_protocols TLSv1.3;
    ssl_ecdh_curve X25519;
  }
  server {
    listen 8443 ssl;
    server_name api.example.invalid;
    ssl_protocols TLSv1.3;
    ssl_ecdh_curve X25519MLKEM768;
  }
  server {
    listen 9443 ssl;
    server_name admin.example.invalid;
    ssl_protocols TLSv1.3;
    ssl_ecdh_curve X25519;
  }
}
`

	t.Run("nginx_third_block_downgraded_with_existing_classical_fails", func(t *testing.T) {
		t.Parallel()
		r := newGitTestRepo(t)
		r.write("nginx.conf", baseThreeBlockNginx)
		r.commitAll("base with [classical, hybrid, hybrid]")

		r.branch("pr-downgrade-third")
		r.write("nginx.conf", downgradedThreeBlockNginx)
		r.commitAll("downgrade third server block to classical X25519")

		res := evalAndValidate(t, r.dir, "main..pr-downgrade-third", pol)
		if res.GateStatus != model.GateFail || len(res.Regressions) != 1 || res.Regressions[0].RuleID != policy.RuleGateNewClassical {
			t.Fatalf("expected GateFail with 1 LATIS-GATE-003 regression, got status=%s regs=%+v", res.GateStatus, res.Regressions)
		}
	})

	t.Run("nginx_unchanged_multi_block_comment_edit_passes", func(t *testing.T) {
		t.Parallel()
		r := newGitTestRepo(t)
		r.write("nginx.conf", baseThreeBlockNginx)
		r.commitAll("base with [classical, hybrid, hybrid]")

		r.branch("pr-comment")
		r.write("nginx.conf", "# comment\n"+baseThreeBlockNginx)
		r.commitAll("comment edit only")

		res := evalAndValidate(t, r.dir, "main..pr-comment", pol)
		if res.GateStatus != model.GatePass || len(res.Regressions) != 0 {
			t.Fatalf("expected GatePass for comment-only edit, got status=%s regs=%+v", res.GateStatus, res.Regressions)
		}
	})

	t.Run("renamed_file_with_downgraded_third_block_fails", func(t *testing.T) {
		t.Parallel()
		r := newGitTestRepo(t)
		r.write("edge/nginx.conf", baseThreeBlockNginx)
		r.commitAll("base")

		r.branch("pr-rename-pure")
		r.git("mv", "edge/nginx.conf", "edge/gateway.conf")
		r.commitAll("pure rename")
		pureRes := evalAndValidate(t, r.dir, "main..pr-rename-pure", pol)
		if pureRes.GateStatus != model.GatePass || len(pureRes.Regressions) != 0 {
			t.Fatalf("expected pure rename to pass, got status=%s regs=%+v", pureRes.GateStatus, pureRes.Regressions)
		}

		r.branch("pr-rename-downgrade")
		r.git("mv", "edge/nginx.conf", "edge/gateway.conf")
		r.write("edge/gateway.conf", downgradedThreeBlockNginx)
		r.commitAll("rename and downgrade third block")
		downRes := evalAndValidate(t, r.dir, "main..pr-rename-downgrade", pol)
		if downRes.GateStatus != model.GateFail || len(downRes.Regressions) != 1 || downRes.Regressions[0].RuleID != policy.RuleGateNewClassical {
			t.Fatalf("expected rename+downgrade to fail with 1 LATIS-GATE-003 regression, got status=%s regs=%+v", downRes.GateStatus, downRes.Regressions)
		}
	})

	t.Run("go_duplicate_classical_curve_prefs_fails", func(t *testing.T) {
		t.Parallel()
		baseGo := `package srv

import "crypto/tls"

func legacyTLS() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519}}
}

func apiTLS() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}}
}

func adminTLS() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}}
}
`
		headGo := strings.Replace(baseGo, "adminTLS() *tls.Config {\n\treturn &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}}", "adminTLS() *tls.Config {\n\treturn &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519}}", 1)

		r := newGitTestRepo(t)
		r.write("tls.go", baseGo)
		r.commitAll("base go tls configs")

		r.branch("pr-go-downgrade")
		r.write("tls.go", headGo)
		r.commitAll("downgrade adminTLS to classical X25519")

		res := evalAndValidate(t, r.dir, "main..pr-go-downgrade", pol)
		if res.GateStatus != model.GateFail || len(res.Regressions) != 1 || res.Regressions[0].RuleID != policy.RuleGateNewClassical {
			t.Fatalf("expected GateFail with 1 LATIS-GATE-003 regression for duplicate Go classical curves, got status=%s regs=%+v", res.GateStatus, res.Regressions)
		}
	})

	t.Run("inserting_or_downgrading_before_existing_attributes_new_line", func(t *testing.T) {
		t.Parallel()
		r := newGitTestRepo(t)
		r.write("nginx.conf", `http {
  server {
    listen 443 ssl;
    server_name legacy.example.invalid;
    ssl_protocols TLSv1.3;
    ssl_ecdh_curve X25519;
  }
}
`)
		r.commitAll("base with one classical block")

		r.branch("pr-insert-before")
		r.write("nginx.conf", `http {
  server {
    listen 8443 ssl;
    server_name newly-added.example.invalid;
    ssl_protocols TLSv1.3;
    ssl_ecdh_curve X25519;
  }
  server {
    listen 443 ssl;
    server_name legacy.example.invalid;
    ssl_protocols TLSv1.3;
    ssl_ecdh_curve X25519;
  }
}
`)
		r.commitAll("insert new classical block before existing one")

		insertRes := evalAndValidate(t, r.dir, "main..pr-insert-before", pol)
		if insertRes.GateStatus != model.GateFail || len(insertRes.Regressions) != 1 {
			t.Fatalf("expected 1 regression, got status=%s regs=%+v", insertRes.GateStatus, insertRes.Regressions)
		}
		if insertRes.Regressions[0].Line != 6 {
			t.Fatalf("expected regression attributed to inserted line 6 (not shifted unchanged line 12), got line %d (%+v)", insertRes.Regressions[0].Line, insertRes.Regressions[0])
		}

		// Also verify in-place downgrade of an earlier hybrid block reports the downgraded line, not the later unchanged classical block.
		r2 := newGitTestRepo(t)
		r2.write("nginx.conf", `http {
  server {
    listen 8443 ssl;
    server_name api.example.invalid;
    ssl_protocols TLSv1.3;
    ssl_ecdh_curve X25519MLKEM768;
  }
  server {
    listen 9443 ssl;
    server_name admin.example.invalid;
    ssl_protocols TLSv1.3;
    ssl_ecdh_curve X25519MLKEM768;
  }
  server {
    listen 443 ssl;
    server_name legacy.example.invalid;
    ssl_protocols TLSv1.3;
    ssl_ecdh_curve X25519;
  }
}
`)
		r2.commitAll("base with hybrid before classical")
		r2.branch("pr-downgrade-first")
		r2.write("nginx.conf", `http {
  server {
    listen 8443 ssl;
    server_name api.example.invalid;
    ssl_protocols TLSv1.3;
    ssl_ecdh_curve X25519;
  }
  server {
    listen 9443 ssl;
    server_name admin.example.invalid;
    ssl_protocols TLSv1.3;
    ssl_ecdh_curve X25519MLKEM768;
  }
  server {
    listen 443 ssl;
    server_name legacy.example.invalid;
    ssl_protocols TLSv1.3;
    ssl_ecdh_curve X25519;
  }
}
`)
		r2.commitAll("downgrade first block before unchanged classical block")

		downRes := evalAndValidate(t, r2.dir, "main..pr-downgrade-first", pol)
		if downRes.GateStatus != model.GateFail || len(downRes.Regressions) != 1 {
			t.Fatalf("expected 1 regression, got status=%s regs=%+v", downRes.GateStatus, downRes.Regressions)
		}
		if downRes.Regressions[0].Line != 6 {
			t.Fatalf("expected regression attributed to downgraded line 6 (not unchanged line 18), got line %d (%+v)", downRes.Regressions[0].Line, downRes.Regressions[0])
		}
	})

	t.Run("large_file_exceeding_lcs_cutoff_with_changed_header_and_footer_attributes_inserted_line", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name            string
			insertedSrvName string
			extraComments   int
			tailComment     bool
		}{
			{name: "with_unique_anchor", insertedSrvName: "inserted.example.invalid"},
			{name: "zero_unique_middle_lines", insertedSrvName: "legacy.example.invalid"},
			{name: "myers_middle_alignment_without_anchors", insertedSrvName: "legacy.example.invalid", extraComments: 20, tailComment: true},
			{name: "exhausted_myers_budget_with_1025_generated_comments", insertedSrvName: "legacy.example.invalid", extraComments: 1025, tailComment: true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				buildLargeNginx := func(header, footer string, insertEarly bool) string {
					var b strings.Builder
					b.WriteString(header)
					b.WriteString("\nhttp {\n")
					if insertEarly {
						b.WriteString("  server {\n")
						b.WriteString("    listen 443 ssl;\n")
						b.WriteString("    server_name " + tc.insertedSrvName + ";\n")
						b.WriteString("    ssl_protocols TLSv1.3;\n")
						b.WriteString("    ssl_ecdh_curve X25519;\n")
						b.WriteString("  }\n")
						for i := 0; i < tc.extraComments; i++ {
							b.WriteString("  # generated comment\n")
						}
					}
					for i := 0; i < 380; i++ {
						b.WriteString("  # repeated padding line\n")
					}
					b.WriteString("  server {\n")
					b.WriteString("    listen 443 ssl;\n")
					b.WriteString("    server_name legacy.example.invalid;\n")
					b.WriteString("    ssl_protocols TLSv1.3;\n")
					b.WriteString("    ssl_ecdh_curve X25519;\n")
					b.WriteString("  }\n")
					for i := 0; i < 230; i++ {
						b.WriteString("  # repeated padding line\n")
					}
					if insertEarly && tc.tailComment {
						b.WriteString("  # generated tail comment\n")
					}
					b.WriteString("}\n")
					b.WriteString(footer)
					b.WriteString("\n")
					return b.String()
				}

				r := newGitTestRepo(t)
				r.write("nginx.conf", buildLargeNginx("# header v1", "# footer v1", false))
				r.commitAll("base 620-line nginx config")

				r.branch("pr-large-insert")
				r.write("nginx.conf", buildLargeNginx("# header v2", "# footer v2", true))
				r.commitAll("change header/footer and insert classical block at top")

				res := evalAndValidate(t, r.dir, "main..pr-large-insert", pol)
				if res.GateStatus != model.GateFail || len(res.Regressions) != 1 || res.Regressions[0].RuleID != policy.RuleGateNewClassical {
					t.Fatalf("expected 1 LATIS-GATE-003 regression, got status=%s regs=%+v", res.GateStatus, res.Regressions)
				}
				// Inserted block has ssl_ecdh_curve X25519; on line 7 (unchanged block shifted to line 393+extraComments).
				if res.Regressions[0].Line != 7 {
					t.Fatalf("expected regression attributed to inserted line 7 (not shifted unchanged line %d), got line %d (%+v)", 393+tc.extraComments, res.Regressions[0].Line, res.Regressions[0])
				}
			})
		}
	})
}

func TestDiffGateThreeDotRangeUsesMergeBase(t *testing.T) {
	t.Parallel()
	pol := policyWithPack(t, model.PackPQC)

	revParse := func(t *testing.T, dir, ref string) string {
		t.Helper()
		out, err := exec.CommandContext(t.Context(), "git", "-C", dir, "rev-parse", "--verify", ref).Output()
		if err != nil {
			t.Fatalf("rev-parse %s: %v", ref, err)
		}
		return strings.TrimSpace(string(out))
	}

	r := newGitTestRepo(t)
	r.write("nginx.conf", "server {\n  listen 443 ssl;\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519;\n}\n")
	r.commitAll("fork base with classical nginx")
	forkSHA := revParse(t, r.dir, "HEAD")

	// Branch feat forks before main upgrades nginx.conf to hybrid ML-KEM.
	r.branch("feat")
	r.write("README.md", "# feature docs\n")
	r.commitAll("add readme on feat")
	featSHA := revParse(t, r.dir, "HEAD")

	// main advances by upgrading nginx.conf to hybrid ML-KEM.
	r.git("checkout", "main")
	r.write("nginx.conf", "server {\n  listen 443 ssl;\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n")
	r.commitAll("upgrade nginx to hybrid on main after fork")
	mainSHA := revParse(t, r.dir, "HEAD")

	// Three-dot range main...feat must diff merge-base(main, feat)..feat -> PASS!
	threeDotRes := evalAndValidate(t, r.dir, "main...feat", pol)
	if threeDotRes.GateStatus != model.GatePass || len(threeDotRes.Regressions) != 0 {
		t.Fatalf("expected main...feat to PASS (merge-base semantics), got status=%s regs=%+v", threeDotRes.GateStatus, threeDotRes.Regressions)
	}
	if threeDotRes.BaseSHA != forkSHA || threeDotRes.HeadSHA != featSHA {
		t.Fatalf("expected BaseSHA=%s (merge-base) HeadSHA=%s, got BaseSHA=%s HeadSHA=%s", forkSHA, featSHA, threeDotRes.BaseSHA, threeDotRes.HeadSHA)
	}
	if !slices.Equal(threeDotRes.ChangedFiles, []string{"README.md"}) {
		t.Fatalf("expected ChangedFiles=[README.md], got %v", threeDotRes.ChangedFiles)
	}

	// Two-dot range main..feat continues to diff main directly against feat.
	twoDotRes := evalAndValidate(t, r.dir, "main..feat", pol)
	if twoDotRes.BaseSHA != mainSHA || twoDotRes.HeadSHA != featSHA {
		t.Fatalf("expected two-dot BaseSHA=%s HeadSHA=%s, got BaseSHA=%s HeadSHA=%s", mainSHA, featSHA, twoDotRes.BaseSHA, twoDotRes.HeadSHA)
	}
	if twoDotRes.GateStatus != model.GateFail {
		t.Fatalf("expected main..feat to report removal of main's nginx.conf, got status=%s", twoDotRes.GateStatus)
	}

	// Genuine regression on diverged feat branch must STILL fail under main...feat.
	r.git("checkout", "feat")
	r.write("bad.conf", "server {\n  listen 443 ssl;\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519;\n}\n")
	r.commitAll("introduce classical curve on feat")

	regRes := evalAndValidate(t, r.dir, "main...feat", pol)
	if regRes.GateStatus != model.GateFail || len(regRes.Regressions) != 1 || regRes.Regressions[0].File != "bad.conf" {
		t.Fatalf("expected main...feat to catch genuine regression in bad.conf, got status=%s regs=%+v", regRes.GateStatus, regRes.Regressions)
	}

	// Unrelated histories and leading-dash refs must fail closed.
	r.git("checkout", "--orphan", "orphan-branch")
	r.git("rm", "-rf", ".")
	r.write("orphan.txt", "disjoint\n")
	r.commitAll("orphan commit")
	if _, err := diffgate.EvaluateRange(t.Context(), r.dir, "main...orphan-branch", pol); err == nil {
		t.Fatal("expected error for three-dot range across unrelated histories")
	}
	if _, err := diffgate.EvaluateRange(t.Context(), r.dir, "-bad...feat", pol); err == nil {
		t.Fatal("expected error for leading-dash base ref in three-dot range")
	}
	if _, err := diffgate.EvaluateRange(t.Context(), r.dir, "main...-bad", pol); err == nil {
		t.Fatal("expected error for leading-dash head ref in three-dot range")
	}
}

func TestDiffGateThreeDotResolvesHeadOnceAndRedactsGitStderr(t *testing.T) {
	pol := policyWithPack(t, model.PackPQC)
	realGit, err := exec.LookPath("git")
	if err != nil {
		t.Fatal(err)
	}
	escapedGit := strings.ReplaceAll(realGit, "'", "'\\''")

	t.Run("head_ref_resolved_once_before_merge_base", func(t *testing.T) {
		r := newGitTestRepo(t)
		r.write("nginx.conf", "server {\n  listen 443 ssl;\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519;\n}\n")
		r.commitAll("fork base")
		forkOut, err := exec.CommandContext(t.Context(), realGit, "-C", r.dir, "rev-parse", "--verify", "HEAD").Output()
		if err != nil {
			t.Fatal(err)
		}
		forkSHA := strings.TrimSpace(string(forkOut))

		r.branch("feat")
		r.write("README.md", "# v1\n")
		r.commitAll("feat v1")
		feat1Out, err := exec.CommandContext(t.Context(), realGit, "-C", r.dir, "rev-parse", "--verify", "HEAD").Output()
		if err != nil {
			t.Fatal(err)
		}
		feat1SHA := strings.TrimSpace(string(feat1Out))

		// Create a second commit on a side ref that the fake git wrapper will point feat at after the first rev-parse.
		r.write("bad.conf", "server {\n  listen 443 ssl;\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519;\n}\n")
		r.commitAll("feat v2 regression")
		feat2Out, err := exec.CommandContext(t.Context(), realGit, "-C", r.dir, "rev-parse", "--verify", "HEAD").Output()
		if err != nil {
			t.Fatal(err)
		}
		feat2SHA := strings.TrimSpace(string(feat2Out))
		r.git("update-ref", "refs/heads/feat", feat1SHA)

		r.git("checkout", "main")
		r.write("nginx.conf", "server {\n  listen 443 ssl;\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n")
		r.commitAll("main hybrid upgrade")

		binDir := t.TempDir()
		mbLog := filepath.Join(binDir, "merge-base.log")
		marker := filepath.Join(binDir, "moved")
		script := "#!/bin/sh\n" +
			"is_mb=0\n" +
			"is_head_rp=0\n" +
			"for a in \"$@\"; do\n" +
			"  if [ \"$a\" = \"merge-base\" ]; then is_mb=1; fi\n" +
			"  if [ \"$a\" = \"feat^{commit}\" ]; then is_head_rp=1; fi\n" +
			"done\n" +
			"if [ \"$is_mb\" -eq 1 ]; then\n" +
			"  printf '%s\\n' \"$*\" >> '" + strings.ReplaceAll(mbLog, "'", "'\\''") + "'\n" +
			"  exec '" + escapedGit + "' \"$@\"\n" +
			"fi\n" +
			"if [ \"$is_head_rp\" -eq 1 ] && [ ! -f '" + strings.ReplaceAll(marker, "'", "'\\''") + "' ]; then\n" +
			"  out=\"$('" + escapedGit + "' \"$@\")\"\n" +
			"  rc=$?\n" +
			"  touch '" + strings.ReplaceAll(marker, "'", "'\\''") + "'\n" +
			"  '" + escapedGit + "' -C '" + strings.ReplaceAll(r.dir, "'", "'\\''") + "' update-ref refs/heads/feat '" + feat2SHA + "'\n" +
			"  printf '%s\\n' \"$out\"\n" +
			"  exit $rc\n" +
			"fi\n" +
			"exec '" + escapedGit + "' \"$@\"\n"
		if writeErr := testutil.WriteExecutableFile(filepath.Join(binDir, "git"), []byte(script), 0o700); writeErr != nil {
			t.Fatal(writeErr)
		}
		t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

		res := evalAndValidate(t, r.dir, "main...feat", pol)
		if res.BaseSHA != forkSHA || res.HeadSHA != feat1SHA {
			t.Fatalf("expected consistent BaseSHA=%s HeadSHA=%s despite moving feat ref, got BaseSHA=%s HeadSHA=%s", forkSHA, feat1SHA, res.BaseSHA, res.HeadSHA)
		}
		if res.GateStatus != model.GatePass {
			t.Fatalf("expected PASS for immutable feat v1 snapshot, got status=%s regs=%+v", res.GateStatus, res.Regressions)
		}
		mbBytes, readErr := os.ReadFile(mbLog)
		if readErr != nil {
			t.Fatalf("read merge-base log: %v", readErr)
		}
		if !strings.Contains(string(mbBytes), feat1SHA) || strings.Contains(string(mbBytes), "feat") {
			t.Fatalf("expected merge-base to receive immutable commit SHA %s rather than symbolic ref, got %q", feat1SHA, string(mbBytes))
		}
	})

	t.Run("merge_base_failure_omits_raw_git_stderr", func(t *testing.T) {
		r := newGitTestRepo(t)
		r.write("README.md", "# base\n")
		r.commitAll("init")
		r.branch("feat")
		r.write("README.md", "# feat\n")
		r.commitAll("feat")

		binDir := t.TempDir()
		script := "#!/bin/sh\n" +
			"for a in \"$@\"; do\n" +
			"  if [ \"$a\" = \"merge-base\" ]; then\n" +
			"    printf 'X-API-Key: demoMergeBaseSecret99\\nfatal: custom unexpected failure\\n' >&2\n" +
			"    exit 128\n" +
			"  fi\n" +
			"done\n" +
			"exec '" + escapedGit + "' \"$@\"\n"
		if writeErr := testutil.WriteExecutableFile(filepath.Join(binDir, "git"), []byte(script), 0o700); writeErr != nil {
			t.Fatal(writeErr)
		}
		t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

		_, evalErr := diffgate.EvaluateRange(t.Context(), r.dir, "main...feat", pol)
		if evalErr == nil || strings.Contains(evalErr.Error(), "demoMergeBaseSecret99") || strings.Contains(evalErr.Error(), "custom unexpected failure") {
			t.Fatalf("expected error without raw git stderr, got %v", evalErr)
		}
	})
}
